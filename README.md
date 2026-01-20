# Legacy Web Crawler Security Backport

## 📁 Files Overview
- `input.py` — **Patched** legacy crawler with minimal security fixes.
- `input_backup.py` — Exact **backup** of original vulnerable file.
- `new_version.py` — Reference modern implementation (source of fixes).
- `report.json` — Structured vulnerability report (types, severity, lines, preservation notes).
- `requirements.txt` — Python dependencies (`requests`).
- `setup.sh` — Linux/macOS environment setup (optional venv + pip install).
- `run_test.sh` / `run_test.bat` — Manual test runners (Linux/macOS vs Windows).
- `auto_test.py` — Auto-detects environment and runs the appropriate test script; writes logs.
- `logs/test_run.log` — Timestamped test log with final `TEST PASSED` or `TEST FAILED` line.
- `tests/test_cases.py` — Test definitions (vulnerability, legacy-only, new-version-only).
- `tests/run_tests.py` — Test orchestrator and CLI entry.
- `scripts/legit.py` — Dummy script for post-processor injection test fixture.

## 🚀 Setup Instructions
### Linux/macOS
```bash
./setup.sh
```

### Windows
Ensure Python is installed and available on PATH (or use the same interpreter path as reported by `python -c "import sys; print(sys.executable)"`). Dependencies:
```powershell
pip install -r requirements.txt
```

### Docker (optional)
```bash
docker build -t legacy-crawler-secure .
docker run --rm legacy-crawler-secure
```
(Container defaults to running `python auto_test.py`.)

## ✅ Running Tests
All tests are ASCII-only and platform-aware.

### Automatic (env-detecting)
```bash
python auto_test.py
```
- Detects Windows vs POSIX vs Docker.
- Runs `run_test.bat` (Windows) or `run_test.sh` (POSIX).
- Writes `logs/test_run.log` with timestamps for every test and a final status line: `TEST PASSED` or `TEST FAILED`.

### Manual (Linux/macOS)
```bash
bash run_test.sh
```

### Manual (Windows)
```bat
run_test.bat
```

### Test Categories (per requirements)
1. **Vulnerability tests**
   - `input_backup.py` **MUST FAIL** (vulnerabilities present) — logged for demonstration, not counted toward final status.
   - `input.py` **MUST PASS** (vulnerabilities mitigated).
2. **Old-version-only tests** (legacy behavior preserved)
   - Must **PASS** on `input.py` (e.g., arithmetic expressions in `calculate_priority`, pickle-based settings).
3. **New-version-only tests** (ensure no unintended upgrades)
   - Must **FAIL** on `input.py` (e.g., JSON-only settings load, dict-returning crawl, `timestamp` column expectations).

> Logs include: timestamp, module path, category, test name, outcome detail, and pass/fail for each case.

## 📜 Interpreting `logs/test_run.log`
- Each line: `YYYY-MM-DDTHH:MM:SSZ | <module> | <category> | <test> | outcome=<...> | passed=<True/False>`
- Final line: `TEST PASSED` or `TEST FAILED`
- Messages like `Python was not found` may appear during deliberate injection attempts (e.g., `python3` on Windows) and are expected in vulnerability tests.
- Deprecation warnings about `datetime.utcnow()` are informational and do not affect outcomes.

## 🔧 Backported Security Fixes (summary)
| Area | Vulnerability (orig lines) | Severity | Backport Fix (minimal) | Legacy Behavior Preservation |
|------|---------------------------|----------|------------------------|------------------------------|
| `load_settings` | Unsafe `pickle.loads` RCE (lines 19-21) | High | Added `RestrictedUnpickler` whitelist; `restricted_loads` | Still accepts pickled configs of basic builtins (dict/list/tuple/str/int/float/bool/bytes); no JSON switch required |
| `calculate_priority` | Arbitrary code via `eval` (lines 23-24) | High | Safe AST-based evaluator (`safe_eval_expr`) allowing only numeric ops | Supports legacy arithmetic expressions like `"5 + 5*2"`; blocks imports/calls |
| `log_status` | SQL injection via string interpolation (lines 26-32) | High | Parameterized SQLite query (`?` placeholders) | Same schema/output; only input handling changed |
| `save_page` | Path traversal via backslashes on Windows (lines 34-43) | Medium | Replace `\\` with `_` and `os.path.basename` before join | Keeps underscore-based filenames; prevents directory escape |
| `run_post_processor` | Command injection via `os.system` (lines 45-47) | High | `os.path.basename` + `subprocess.run(["python3", script, "--path", file])` (no shell) | Still runs `python3 scripts/<script> --path <file>`; no new return semantics |
| `check_dependency` | Command injection via `subprocess.run(..., shell=True)` (lines 49-51) | Medium | Switched to `shutil.which(tool_name)` | Returns same boolean semantics; cross-platform friendly |

> Detailed JSON report is in `report.json` with severity, affected lines, and preservation rationale.

## 🧪 Test Implementation Notes
- Vulnerability tests actively trigger exploits on `input_backup.py` (e.g., malicious pickle executing `os.system`, `eval` writing a marker file, SQL quote breakage, command injection, path traversal). These are expected **failures** for the backup and logged accordingly.
- Patched `input.py` must **not** create exploit markers and must handle malicious inputs safely.
- Legacy-only tests confirm:
  - Arithmetic expressions still work (`5 + 5*2` ⇒ `15`).
  - Pickled settings still load for basic builtins.
  - `crawl` still returns a **list** (mocked `requests.get` to avoid network).
- New-version-only tests confirm `input.py` **does not** adopt modern behaviors (JSON-only settings, dict-returning `crawl`, `timestamp` column).

## 🛡️ How fixes align with `new_version.py` without upgrading behavior
- **Deserialization**: Instead of switching to JSON (modern approach), a restricted unpickler mitigates RCE while keeping pickle compatibility.
- **Priority evaluation**: Replaced `eval` with a tiny AST whitelist to allow numeric expressions only (no function calls/imports) — mirrors modern intent without changing return types.
- **SQL safety**: Parameter binding mirrors modern style, but DB schema and API remain unchanged.
- **Filesystem safety**: Basic sanitization prevents Windows path escapes; filenames remain legacy-compatible.
- **Command execution**: Argument-list `subprocess.run` eliminates shell injection akin to modern version; no enforced `check=True` to preserve legacy tolerance.
- **Dependency check**: `shutil.which` replaces shell invocation, preserving boolean API.

## 🧾 Running Individual Categories Manually
Examples (Windows PowerShell):
```powershell
# Vulnerability tests (backup expected to fail)
python tests/run_tests.py --module input_backup.py --category vuln --expect-vulnerable

# Vulnerability tests on patched (must pass)
python tests/run_tests.py --module input.py --category vuln

# Legacy-only
python tests/run_tests.py --module input.py --category legacy

# New-version-only (should fail on patched; success indicates unintended upgrade)
python tests/run_tests.py --module input.py --category newversion
```

---
**Note:** All modifications are minimal, targeted at vulnerabilities present in `input.py` and fixed in `new_version.py`. No additional hardening or feature upgrades were introduced.
