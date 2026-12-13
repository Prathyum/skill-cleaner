"""Pluggable Cisco AI Defense (cisco-ai-skill-scanner) verification adapter.

Keeps a warm persistent Python worker inside the isolated ``.cisco-venv`` so
heavy imports (``yara-x``, ``onnxruntime``, ``magika``, ``litellm``) happen
once instead of on every scan, while avoiding ``skill_scanner`` module-name
collisions with ``src/skill_scanner``. Falls back to one-shot subprocess or
degrades gracefully when the CLI is absent or times out.
"""

from __future__ import annotations

import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

_DEFAULT_TIMEOUT_SECONDS = 25.0
_WARMUP_TIMEOUT_SECONDS = 30.0
_MAX_MULTI_SKILL_DIRS = 5
_MAX_FINDINGS_RETURNED = 50
_TMP_PATH_RE = re.compile(r"(?:/private)?/(?:tmp|var/folders)[^\s'\"`]+")
_SEVERITY_RANK = {
    "SAFE": 0,
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}
_REPO_ROOT = Path(__file__).resolve().parents[2]

_WORKER_SCRIPT = """
import contextlib, json, sys
with contextlib.redirect_stdout(sys.stderr):
    from skill_scanner import SkillScanner
    scanner = SkillScanner()
    try:
        from skill_scanner.core.analyzers import BehavioralAnalyzer, TriggerAnalyzer
        scanner.analyzers.extend([BehavioralAnalyzer(), TriggerAnalyzer()])
    except Exception:
        pass
sys.stdout.write(json.dumps({"ready": True}) + "\\n")
sys.stdout.flush()
for raw_line in sys.stdin:
    raw_line = raw_line.strip()
    if not raw_line:
        continue
    try:
        req = json.loads(raw_line)
        with contextlib.redirect_stdout(sys.stderr):
            res = scanner.scan_skill(req["path"])
            payload = res.to_dict() if hasattr(res, "to_dict") else {}
        sys.stdout.write(json.dumps({"ok": True, "data": payload}) + "\\n")
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}) + "\\n")
    sys.stdout.flush()
""".strip()


def resolve_cisco_bin() -> str | None:
    """Locate the Cisco skill-scanner CLI binary if configured or installed."""
    disabled = os.environ.get("SKILL_CLEANER_CISCO_DISABLE", "").strip().lower()
    if disabled in {"1", "true", "yes", "on"}:
        return None

    override = os.environ.get("SKILL_CLEANER_CISCO_BIN", "").strip()
    if override:
        override_path = Path(override)
        if override_path.is_file():
            return str(override_path)
        return shutil.which(override)

    isolated_bin = _REPO_ROOT / ".cisco-venv" / "bin" / "skill-scanner"
    if isolated_bin.is_file():
        return str(isolated_bin)

    for candidate in ("cisco-ai-skill-scanner", "skill-scanner"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def _resolve_isolated_python(bin_path: str) -> str | None:
    candidate = Path(bin_path).with_name("python")
    if candidate.is_file():
        return str(candidate)
    return None


def _redact_finding_path(raw_path: str, target_dir: Path, prefix: str = "") -> str:
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return ""

    for root in (str(target_dir.resolve()), str(target_dir)):
        if cleaned == root:
            cleaned = "."
        elif cleaned.startswith(root + "/") or cleaned.startswith(root + "\\"):
            cleaned = cleaned[len(root) + 1 :]

    cleaned = cleaned.replace("\\", "/").lstrip("/")
    if cleaned.startswith(("tmp/", "var/folders/", "private/var/folders/")):
        cleaned = Path(cleaned).name
    if prefix and cleaned and cleaned != ".":
        return f"{prefix}/{cleaned}"
    return cleaned


def _build_worker_env() -> dict[str, str]:
    """Return a scrubbed environment for Cisco subprocesses without parent secrets."""
    tmp_dir = "/tmp" if os.path.isdir("/tmp") else tempfile.gettempdir()
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": tmp_dir,
        "TMPDIR": tmp_dir,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _redact_error_paths(message: str) -> str:
    redacted = _TMP_PATH_RE.sub("<temp-path>", message or "")
    sys_tmp = tempfile.gettempdir()
    if sys_tmp and sys_tmp in redacted:
        redacted = redacted.replace(sys_tmp, "<temp-path>")
    return redacted


def _unavailable(reason: str) -> dict[str, object]:
    return {
        "engine": "cisco-ai-skill-scanner",
        "available": False,
        "reason": _redact_error_paths(reason),
    }


def _normalize_cisco_payload(
    data: object,
    skill_dir: Path,
    *,
    prefix: str = "",
) -> dict[str, object]:
    if not isinstance(data, dict):
        return _unavailable("Cisco verifier returned unexpected payload.")

    raw_findings = data.get("findings")
    findings_list = raw_findings if isinstance(raw_findings, list) else []
    normalized_findings: list[dict[str, object]] = []
    for item in findings_list[:_MAX_FINDINGS_RETURNED]:
        if not isinstance(item, dict):
            continue
        normalized_findings.append(
            {
                "rule_id": str(item.get("rule_id") or ""),
                "severity": str(item.get("severity") or "INFO").upper(),
                "title": str(item.get("title") or ""),
                "file_path": _redact_finding_path(
                    str(item.get("file_path") or ""),
                    skill_dir,
                    prefix=prefix,
                ),
            }
        )

    findings_count = data.get("findings_count")
    if not isinstance(findings_count, int) or isinstance(findings_count, bool):
        findings_count = len(normalized_findings)

    analyzers_raw = data.get("analyzers_used")
    analyzers_used = (
        [str(a) for a in analyzers_raw if isinstance(a, str)]
        if isinstance(analyzers_raw, list)
        else []
    )
    duration_ms = data.get("duration_ms")
    if not isinstance(duration_ms, int) or isinstance(duration_ms, bool):
        sec = data.get("scan_duration_seconds")
        duration_ms = int(round(float(sec) * 1000)) if isinstance(sec, (int, float)) else 0

    return {
        "engine": "cisco-ai-skill-scanner",
        "available": True,
        "is_safe": bool(data.get("is_safe", findings_count == 0)),
        "max_severity": str(data.get("max_severity") or "SAFE").upper(),
        "findings_count": findings_count,
        "analyzers_used": analyzers_used,
        "duration_ms": duration_ms,
        "findings": normalized_findings,
    }


class _WarmCiscoWorker:
    """Thread-safe persistent subprocess running SkillScanner in the isolated venv."""

    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._attempt_event = threading.Event()
        self._warming = False
        self._last_error: str | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._python_bin: str | None = None

    @staticmethod
    def _kill_proc(proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass

    def _reset_proc(self) -> None:
        with self._state_lock:
            proc = self._proc
            self._proc = None
            self._attempt_event.clear()
        self._kill_proc(proc)

    def _readline_timed(self, proc: subprocess.Popen[str], timeout_seconds: float) -> str:
        assert proc.stdout is not None
        ready, _, _ = select.select([proc.stdout], [], [], max(0.2, timeout_seconds))
        if not ready:
            raise TimeoutError(f"Cisco verification timed out after {timeout_seconds:g}s.")
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("Cisco verifier worker exited unexpectedly.")
        return line.strip()

    def start_warmup(self, python_bin: str) -> threading.Thread | None:
        with self._state_lock:
            if (
                self._proc is not None
                and self._proc.poll() is None
                and self._python_bin == python_bin
                and self._attempt_event.is_set()
            ):
                return None
            if self._warming and self._python_bin == python_bin:
                return None
            self._attempt_event.clear()
            self._last_error = None
            self._warming = True
            self._python_bin = python_bin

        def _run_warmup() -> None:
            proc: subprocess.Popen[str] | None = None
            old_proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    [python_bin, "-u", "-c", _WORKER_SCRIPT],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                    env=_build_worker_env(),
                    cwd=tempfile.gettempdir(),
                )
                ready_line = self._readline_timed(proc, _WARMUP_TIMEOUT_SECONDS)
                ready_data = json.loads(ready_line)
                if not isinstance(ready_data, dict) or not ready_data.get("ready"):
                    raise RuntimeError("Cisco worker failed readiness handshake.")
                with self._state_lock:
                    old_proc = self._proc
                    self._proc = proc
                    self._python_bin = python_bin
                    self._last_error = None
                    self._warming = False
                    self._attempt_event.set()
                    proc = None
            except Exception as exc:
                with self._state_lock:
                    old_proc = self._proc
                    self._proc = None
                    self._last_error = f"Cisco verifier worker failed: {exc}"
                    self._warming = False
                    self._attempt_event.set()
            finally:
                self._kill_proc(proc)
                self._kill_proc(old_proc)

        thread = threading.Thread(target=_run_warmup, name="cisco-worker-warmup", daemon=True)
        thread.start()
        return thread

    def scan_dir(
        self,
        python_bin: str,
        skill_dir: Path,
        *,
        timeout_seconds: float,
        prefix: str = "",
    ) -> dict[str, object]:
        deadline = time.monotonic() + max(0.5, float(timeout_seconds))
        self.start_warmup(python_bin)
        if not self._attempt_event.wait(timeout=max(0.1, deadline - time.monotonic())):
            return _unavailable(f"Cisco verification timed out after {timeout_seconds:g}s.")

        with self._io_lock:
            with self._state_lock:
                proc = self._proc
                last_error = self._last_error
                proc_python = self._python_bin
            if proc is None or proc.poll() is not None or proc_python != python_bin:
                self._reset_proc()
                return _unavailable(last_error or "Cisco verifier worker is unavailable.")

            remaining = deadline - time.monotonic()
            if remaining <= 0.1:
                return _unavailable(f"Cisco verification timed out after {timeout_seconds:g}s.")

            try:
                assert proc.stdin is not None
                proc.stdin.write(json.dumps({"path": str(skill_dir)}) + "\n")
                proc.stdin.flush()
                resp_line = self._readline_timed(proc, remaining)
                resp = json.loads(resp_line)
            except TimeoutError as exc:
                self._reset_proc()
                return _unavailable(str(exc))
            except Exception as exc:
                self._reset_proc()
                return _unavailable(f"Cisco verifier worker failed: {exc}")

        if not isinstance(resp, dict) or not resp.get("ok"):
            err_msg = str(resp.get("error") if isinstance(resp, dict) else "unknown error")
            return _unavailable(f"Cisco verifier error: {err_msg}")
        return _normalize_cisco_payload(resp.get("data"), skill_dir, prefix=prefix)


_WARM_WORKER = _WarmCiscoWorker()


def warmup_cisco_worker_async() -> threading.Thread | None:
    """Pre-warm the persistent Cisco verifier worker in a background daemon thread."""
    bin_path = resolve_cisco_bin()
    if bin_path is None:
        return None
    isolated_python = _resolve_isolated_python(bin_path)
    if isolated_python is None:
        return None
    return _WARM_WORKER.start_warmup(isolated_python)


def _scan_single_skill_dir(
    bin_path: str,
    skill_dir: Path,
    *,
    timeout_seconds: float,
    prefix: str = "",
) -> dict[str, object]:
    isolated_python = _resolve_isolated_python(bin_path)
    if isolated_python is not None:
        return _WARM_WORKER.scan_dir(
            isolated_python,
            skill_dir,
            timeout_seconds=timeout_seconds,
            prefix=prefix,
        )

    try:
        proc = subprocess.run(
            [bin_path, "scan", str(skill_dir), "--use-behavioral", "--use-trigger", "--format", "json"],
            capture_output=True,
            text=True,
            timeout=max(0.5, float(timeout_seconds)),
            check=False,
            env=_build_worker_env(),
            cwd=tempfile.gettempdir(),
        )
    except subprocess.TimeoutExpired:
        return _unavailable(f"Cisco verification timed out after {timeout_seconds:g}s.")
    except OSError as exc:
        return _unavailable(f"Failed to launch Cisco verifier: {exc}")

    raw_stdout = (proc.stdout or "").strip()
    if not raw_stdout:
        err_hint = (proc.stderr or "").strip().splitlines()
        detail = err_hint[-1][:160] if err_hint else f"exit code {proc.returncode}"
        return _unavailable(f"Cisco verifier produced no JSON output ({detail}).")

    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError:
        return _unavailable("Cisco verifier returned invalid JSON.")

    return _normalize_cisco_payload(data, skill_dir, prefix=prefix)


def _find_skill_subdirs(target_dir: Path) -> list[Path]:
    dirs = sorted(
        {p.parent for p in target_dir.rglob("SKILL.md") if p.is_file()},
        key=lambda p: p.as_posix(),
    )
    return dirs[:_MAX_MULTI_SKILL_DIRS]


def verify_with_cisco(
    target_dir: Path | str,
    *,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Run Cisco cisco-ai-skill-scanner on a staged or sanitized skill directory."""
    bin_path = resolve_cisco_bin()
    if bin_path is None:
        return _unavailable("Cisco skill-scanner CLI is not installed in this environment.")

    root = Path(target_dir)
    if not root.exists() or not root.is_dir():
        return _unavailable("Target directory is unavailable for verification.")

    if (root / "SKILL.md").is_file():
        return _scan_single_skill_dir(bin_path, root, timeout_seconds=timeout_seconds)

    skill_dirs = _find_skill_subdirs(root)
    if not skill_dirs:
        return _unavailable("No SKILL.md found for Cisco verification.")

    if len(skill_dirs) == 1:
        rel_prefix = skill_dirs[0].relative_to(root).as_posix()
        return _scan_single_skill_dir(
            bin_path,
            skill_dirs[0],
            timeout_seconds=timeout_seconds,
            prefix="" if rel_prefix == "." else rel_prefix,
        )

    per_skill_timeout = max(2.0, timeout_seconds / len(skill_dirs))
    aggregated_findings: list[dict[str, object]] = []
    analyzers_seen: list[str] = []
    total_duration_ms = 0
    total_findings_count = 0
    all_safe = True
    highest_sev = "SAFE"

    for skill_dir in skill_dirs:
        rel_prefix = skill_dir.relative_to(root).as_posix()
        res = _scan_single_skill_dir(
            bin_path,
            skill_dir,
            timeout_seconds=per_skill_timeout,
            prefix="" if rel_prefix == "." else rel_prefix,
        )
        if not res.get("available"):
            return res
        all_safe = all_safe and bool(res.get("is_safe", True))
        sev = str(res.get("max_severity") or "SAFE").upper()
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(highest_sev, 0):
            highest_sev = sev
        total_findings_count += int(res.get("findings_count") or 0)
        total_duration_ms += int(res.get("duration_ms") or 0)
        for analyzer in res.get("analyzers_used") or []:
            if analyzer not in analyzers_seen:
                analyzers_seen.append(str(analyzer))
        for finding in res.get("findings") or []:
            if len(aggregated_findings) < _MAX_FINDINGS_RETURNED:
                aggregated_findings.append(finding)

    return {
        "engine": "cisco-ai-skill-scanner",
        "available": True,
        "is_safe": all_safe,
        "max_severity": highest_sev,
        "findings_count": total_findings_count,
        "analyzers_used": analyzers_seen,
        "duration_ms": total_duration_ms,
        "findings": aggregated_findings,
    }
