<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="SkillCleaner: clean AI agent skills before running them" src="docs/assets/logo-light.svg" width="340">
  </picture>
  <p><strong>Clean AI agent skills before they touch your workspace.</strong></p>
  <p>
    <a href="https://prathyum.com/skill-cleaner"><img src="https://img.shields.io/badge/Try%20Live-prathyum.com%2Fskill--cleaner-0e6b47?style=flat-square" alt="Try Live at prathyum.com/skill-cleaner"></a>
    <img src="https://img.shields.io/badge/Python-3.13%2B-172030?style=flat-square" alt="Python 3.13+">
    <img src="https://img.shields.io/badge/Dependencies-0%20Runtime-b83227?style=flat-square" alt="Zero Runtime Dependencies">
    <img src="https://img.shields.io/badge/Output-Text%20%7C%20JSON%20%7C%20SARIF%202.1.0-1f5ea8?style=flat-square" alt="Output Formats">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-4a586e?style=flat-square" alt="License: Apache 2.0"></a>
  </p>
  <p><a href="https://prathyum.com/skill-cleaner"><strong>Clean a skill online now</strong></a> (zero-execution static checks, exports a clean .zip) or <a href="#quick-start-cli">run the CLI locally</a>.</p>
</div>

---

Agent skills (`SKILL.md`, `scripts/`, `hooks.json`, `.mcp.json`, plugins) inherit your coding agent's filesystem, shell, and credential access across any agent harness or coding application.

**`SkillCleaner`** (`skill-clean` CLI) runs a zero-execution static security audit on folders, archives, and GitHub URLs (Python `3.13` stdlib only), strips risky sidecars with `skill-clean clean`, and verifies installed skills against 7-day SHA-256 receipts. Read the [background write-up](https://prathyum.com/gyan/skill-scanner) or run a one-off check right from GitHub:

```bash
uvx --from git+https://github.com/Prathyum/skill-cleaner skill-clean scan https://github.com/owner/repo
```

| Capability | Web app (`prathyum.com/skill-cleaner`) | CLI (`skill-clean`) |
| --- | --- | --- |
| One-off URL, folder, or archive scan | Yes (up to 15 MB on Cloud Run; 4 MB on Vercel) | Yes (up to 15 MB) |
| Selective clean `.zip` export & reports | Yes | Yes (`--out clean.zip`) |
| Direct `skill-clean clean` (single or `--all`) | No | Yes |
| 7-day SHA-256 receipts & `PreToolUse` auto-scan hook | No | Yes |

## Try SkillCleaner online at prathyum.com/skill-cleaner

Paste any public GitHub skill URL or drop a local folder at **[prathyum.com/skill-cleaner](https://prathyum.com/skill-cleaner)** to clean and verify a skill in seconds:

- **Cleaner-first workflow:** Single-skill `PASS` and `WARN` bundles automatically preview stripped hooks, stealth rules, binaries, and hidden Unicode alongside a Before/After verification summary, with one-click clean `.zip` export.
- **Collapsible full audit:** Inspect the risk score (`0-100`), clickable severity filters, dynamic capability diffs, and `CRITICAL`-first findings on demand inside the audit drawer (auto-expanded when a bundle is `BLOCK`ed).
- **Cisco AI Defense cross-verification:** Alongside SkillCleaner's static checks and sanitizer, the hosted Cloud Run service runs open-source [Cisco AI Defense `cisco-ai-skill-scanner`](https://github.com/cisco-ai-defense/skill-scanner) (YARA-X, bytecode, behavioral dataflow, and trigger analysis) in an isolated environment before and after cleaning. Downloads carry dual verification while the core CLI keeps zero runtime dependencies.
- **Portable exports:** Print/PDF, HTML, Markdown, SARIF `2.1.0`, or raw JSON.
- **Ephemeral staging & strict CSP:** Uploads stage briefly in isolated temp storage during inspection and delete automatically once finished. The UI runs with zero `innerHTML` and strict CSP, and `sessionStorage` strips bulky exports, finding snippets, and URL query strings while retaining recovery metadata.

## When to use SkillCleaner

- **Audit an untrusted agent skill before installing:** Inspect `SKILL.md`, hooks, `.mcp.json`, and bundled scripts without running `git clone` or executing repo code.
- **Detect hidden prompt injection and malicious hooks:** Flag invisible Unicode tags, directive HTML comments, `curl | bash` installers, `eval`/`exec` obfuscation, and credential path reads.
- **Verify installed skills with receipts:** Write a 7-day SHA-256 receipt on disk and re-check it on `PreToolUse` so unscanned, modified, or expired skills are automatically re-scanned before the agent runs them.

## Quick start (CLI)

You need Python `3.13+` and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Clone and set up the project environment
git clone https://github.com/Prathyum/skill-cleaner.git
cd skill-cleaner
uv sync --python 3.13

# 2. Scan a local skill, archive, or GitHub URL
uv run skill-clean scan https://github.com/owner/repo/tree/main/skills/my-skill

# 3. Preview, export a clean .zip, or install cleaned skill files (defaults to ~/.agents/skills/<slug>)
uv run skill-clean clean https://github.com/owner/repo --dry-run
uv run skill-clean clean https://github.com/owner/repo --out clean-skill.zip
uv run skill-clean clean https://github.com/owner/repo

# Or install into a custom skills root (or batch-install a multi-skill repo with --all)
uv run skill-clean clean https://github.com/owner/repo --all --dest ~/.agents/skills
```

Prefer running without cloning? Use `uvx` for one-off checks (harness adapters in `adapters/` still require a local clone):

```bash
# Run a one-off scan or clean .zip export straight from GitHub
uvx --from git+https://github.com/Prathyum/skill-cleaner skill-clean scan https://github.com/owner/repo
uvx --from git+https://github.com/Prathyum/skill-cleaner skill-clean clean https://github.com/owner/repo --out clean.zip

# Or install globally from a local clone while keeping adapters linked
uv tool install --editable .
```

Example output on a clean skill:

```text
Skill Scanner 0.1.0
Source:        https://github.com/owner/repo/tree/main/skills/my-skill
Verdict:       PASS (score 0/100, exit 0)
Bundle SHA256: f6c7b888788c63f6... (3 files)

Capability Diff:
  - [MATCH] Network Access: claimed=None | observed=None
  - [MATCH] Secrets / Env: claimed=None | observed=None

Findings: None
```

## How it works

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
    <img alt="SkillCleaner quarantine pipeline diagram" src="docs/assets/architecture-light.svg" width="100%">
  </picture>
</div>

1. **Intake:** Validates HTTPS URLs with DNS and per-hop redirect SSRF guards (blocking loopback, private, and cloud metadata IPs) and enforces zip-slip and zip-bomb caps (`15 MB`, `500` files, `100:1` decompression ratio; for repositories larger than `15 MB`, sparse-clone locally and scan the skill folder directly). For GitHub `/tree/<ref>/<subpath>` tarballs, it filters to the requested folder first (with unique case-insensitive subpath fallback) and rejects any symlink, hardlink, or disguised binary inside the target bundle without running `git clone` or installers.
2. **Inventory:** Indexes every file across docs, code, hooks, MCP configs, and `.git/hooks/` into one deterministic `bundle_sha256`, skipping volatile git objects and `__pycache__`.
3. **Static analyzers:** Inspects Markdown prose, Python AST (`ast.parse`), shell scripts, fenced shell blocks, JavaScript/TypeScript files, `package.json`, and harness configs offline with zero execution.
4. **Capability diff:** Compares `SKILL.md` frontmatter against observed network hosts, env vars, hooks, and MCP servers (`CAP-01`), then generates a Unicode-stripped `review_brief`.
5. **Verdict & receipts:** Scores deduplicated findings (`0-100`), assigns `PASS` (`0`), `WARN` (`10`), or `BLOCK` (`20`), and records a 7-day SHA-256 receipt (human approvals carry an independent 7-day expiry that rescans do not extend).
6. **Sanitization & Before/After verification (`skill-clean clean` & SkillCleaner web):** Strips disallowed hooks, rules, binaries, and hidden Unicode, re-scans the kept files to confirm `PASS`, and cross-verifies Before/After with open-source [Cisco AI Defense `cisco-ai-skill-scanner`](https://github.com/cisco-ai-defense/skill-scanner) via `web/api/cisco_verifier.py` on the hosted Cloud Run service (and locally when `.cisco-venv` is installed).

## What it catches

| Attack surface | What it detects | Rule / guard |
| --- | --- | --- |
| Prompt smuggling | `U+E0000` Unicode Tags, bidi overrides, zero-width smuggling (preserving RTL/Indic ZWNJ), hidden directive HTML comments | Stripped in `review_brief` and `skill-clean clean` (`INJ-01..04`) |
| Code & shell execution | Python `eval`/`exec` obfuscation, `shell=True`, <code>curl &#124; bash</code>, <code>base64 &#124; sh</code>, unpinned `npx`/`uvx`, JS `eval`/`execSync` | Static AST & syntax checks (`CODE-01..03`, `SH-01..04`, `JS-01`) |
| Credential leaks | Sensitive paths (`~/.ssh`, `.env`, keychain), Discord/Slack webhooks, high-entropy tokens, full env dumps | Exfil & env checks (`EXF-01..03`, `CODE-04`) |
| Harness & git tampering | Agent `hooks.json` overrides, raw MCP commands, `.git/hooks/`, `core.sshCommand`, stealth `rules/` directives | Blocked or stripped (`HOOK-01..02`, `MCP-01`, `RULE-01`) |
| Supply chain & intake | `package.json` install scripts, `.pth` startup hooks, binaries disguised under media extensions, symlink escapes | Fails closed (`PKG-01`, `INTAKE-01..05`, `CAP-01`) |

## CLI reference and exit codes

### Core commands

```bash
# Scan a local folder, SKILL.md, archive, GitHub URL, or HTTPS URL
uv run skill-clean scan <target> [--format text|json|markdown|sarif] [--out FILE] [--no-receipt] [--strict]

# Keep one skill (or all with --all), strip hooks/rules/risky sidecars, verify PASS, and install or pack .zip
uv run skill-clean clean <target> [--skill NAME | --all] [--dest DIR | --out FILE.zip] [--allow-warn] [--dry-run] [--force]

# Verify directory contents against a 7-day SHA-256 receipt
uv run skill-clean verify-receipt /path/to/installed-skill

# Approve a WARN receipt (valid 7 days) or override BLOCK (requires interactive TTY)
uv run skill-clean approve /path/to/installed-skill
uv run skill-clean approve /path/to/installed-skill --force-unsafe
```

### Exit codes

| Code | Verdict / status | Behavior |
| --- | --- | --- |
| `0` | `PASS` / `verified` | Clean scan (`score < 20`, no `MEDIUM`/`HIGH`/`CRITICAL`) or valid matching receipt. |
| `10` | `WARN` / `unverified` | Reviewable findings (`score >= 20` or `MEDIUM`/`HIGH`), missing or expired receipt, or modified files. |
| `20` | `BLOCK` / `blocked` | `CRITICAL` finding or `score >= 70`. Refused by `clean` and denied by `PreToolUse` hooks. |
| `2` | `ERROR` | SSRF block, unsupported URL scheme, archive limit violation, bad arguments, or denied approval. |

## Adapters and trust policy

Running `skill-clean` leaves your agent directories untouched until you opt in with `install-adapter`:

```bash
uv run skill-clean install-adapter --target skill --dry-run
uv run skill-clean install-adapter --target plugin --dry-run
```

- `plugin` installs `plugin.json`, `hooks.json`, and `SKILL.md` to `~/.agents/plugins/skill-scanner` (or a custom `--dest`), wiring `PreToolUse` checks that trust only built-in customizations and `skill-scanner` itself.
- `skill` installs a standalone `SKILL.md` to `~/.agents/skills/skill-scanner` (or a custom `--dest`, e.g. your agent's skills root).
- For agents using the `{hooks: {PreToolUse: ...}}` hook schema, copy [`adapters/hooks/pre-tool-use.example.json`](adapters/hooks/pre-tool-use.example.json) into your hooks config and point `<skill-scanner-bin>` at your binary path (`hook-check` auto-detects the payload format by default, or accepts `--format tool-call|hook-output`).

### Trust tiers and receipt model (`PreToolUse`)

`PreToolUse` hook evaluation (`toolCall` and `tool_name` schemas for file reads/edits and shell commands) inspects paths across user and workspace `.agents/`, customization plugin/skill roots, and enclosing `SKILL.md` or plugin directories.

1. **Always trusted (`~/.config/skill-scan/policy.json` and built-ins):** Built-in customization paths and paths listed under `trusted_paths` pass without prompts across updates. Direct, unchained invocations of `skill-clean`, `uv run skill-clean`, or `python -m skill_scanner.cli` are recognized without tripping recursive prompts.
2. **Receipt-gated (`PASS` or approved `WARN`, auto-scan on first use & after 7 days):** Within the 7-day TTL, unlisted skills run silently with zero prompts while files match a **complete** receipt in `~/.cache/skill-scan/receipts/` bound to the exact `bundle_sha256`, `scanner_version`, and `policy_version`. When an existing local skill is unscanned, modified, or past its 7-day TTL, the `PreToolUse` hook automatically runs a zero-execution static scan: `PASS` writes/refreshes the 7-day receipt and allows without prompting, `BLOCK` denies immediately, and `WARN` prompts and suggests `skill-clean approve`.
3. **Blocked (`BLOCK`):** Any bundle with a `BLOCK` receipt denies tool access (exit `20`), and a `BLOCK` finding on any nested child skill overrides a parent plugin's receipt until removed, cleaned via `skill-clean clean`, trusted in `policy.json`, or approved interactively (`approve --force-unsafe`).

Example `~/.config/skill-scan/policy.json`:

```json
{
  "trusted_paths": [
    "~/.agents/plugins/skill-scanner",
    "~/.agents/plugins/your-trusted-plugin",
    "~/.agents/skills/your-trusted-skill"
  ]
}
```

Override storage directories anytime via `SKILL_SCAN_CONFIG_DIR` (policy) and `SKILL_SCAN_CACHE_DIR` (receipts).

## Roadmap

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/defense-layers-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/defense-layers-light.svg">
    <img alt="SkillCleaner security layers across v1, v2, and v3" src="docs/assets/defense-layers-light.svg" width="100%">
  </picture>
</div>

- **L1 + L2 · v1 (shipped):** Static quarantine & AST core, harness sidecar coverage (`hooks.json`, `.mcp.json`, rules, `.git/hooks`), multi-skill `skill-clean clean` sanitizer & `.zip` exporter, `PreToolUse` 7-day SHA-256 receipt gate, and hosted Cisco AI Defense (`static_analyzer`, `bytecode`, `pipeline`, `correlation`, `behavioral_analyzer`, `trigger_analyzer`).
- **L3 · v2 (next):** Wire Cisco's built-in `LLMAnalyzer` & `--adjudicate` (plus optional `--use-osv` dependency CVE checks) for semantic review and false-positive adjudication instead of maintaining a separate LLM judge.
- **L4 · v3 (planned):** Ephemeral `--sandbox docker` canary execution (`--network=none`, `--cap-drop=ALL`, decoy secrets) to catch runtime-only payloads beyond static dataflow.

## Local web server and Vercel deploy

The `web/` workspace package (`skill-scanner-web`) runs FastAPI on top of the core scanner while keeping zero third-party dependencies in the core package:

```bash
# Install web dependencies into the workspace virtualenv
uv sync --package skill-scanner-web

# Start the local web UI and API (http://127.0.0.1:8000)
uv run --package skill-scanner-web uvicorn api.index:app --app-dir web --reload
```

To run the full dual-engine setup locally with [Cisco AI Defense `cisco-ai-skill-scanner`](https://github.com/cisco-ai-defense/skill-scanner) (YARA-X) without colliding with the `skill_scanner` package name, install it into `.cisco-venv` (gitignored):

```bash
uv venv --python 3.13 .cisco-venv
uv pip install --python .cisco-venv/bin/python cisco-ai-skill-scanner==2.3.3
```

When `.cisco-venv/bin/skill-scanner` (or `SKILL_CLEANER_CISCO_BIN`) is absent, such as on Vercel's 250 MB serverless target, the web API skips the subprocess verifier and relies on the core zero-dependency scanner. Set `SKILL_CLEANER_CISCO_DISABLE=1` to disable it explicitly in tests or local runs.

To deploy your own copy on [Vercel](https://vercel.com/) (lightweight core scanner without the 456 MB `cisco-ai-skill-scanner` dependency):

1. Import this repository and set **Root Directory** to `web`.
2. Enable **Include source files outside of the Root Directory** so Vercel can resolve the root `skill-scanner` package.
3. Optionally set `GITHUB_TOKEN` in Environment Variables to raise GitHub API limits from `60` to `5,000` requests/hour (public web uploads cap at `4 MB` to stay under Vercel's `4.5 MB` request body limit).

### Deploy to Google Cloud Run (with Cisco AI Defense)

Because `cisco-ai-skill-scanner` (`yara-x`, `onnxruntime`, `magika`, `litellm`) exceeds Vercel's 250 MB serverless bundle limit, the root [Dockerfile](Dockerfile) packages FastAPI plus an isolated `/app/.cisco-venv` for Google Cloud Run:

```bash
gcloud run deploy skill-cleaner \
  --source . \
  --region europe-west1 \
  --service-account skill-cleaner-runtime@<PROJECT_ID>.iam.gserviceaccount.com \
  --memory 2Gi \
  --cpu 2 \
  --concurrency 20 \
  --min-instances 0 \
  --max-instances 3 \
  --timeout 60 \
  --allow-unauthenticated
```

## Verification and contributing

```bash
uv run python -m unittest discover -s tests -v
uv run skill-clean scan adapters/skill/skill-scanner --format text --no-receipt
```

## License

Licensed under the [Apache License 2.0](LICENSE).
