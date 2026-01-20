# Backported Security Fixes

## Files
- input.py: Patched legacy crawler with minimal security fixes.
- input_backup.py: Exact copy of the original vulnerable version.
- new_version.py: Reference implementation containing upstream fixes.
- tests.py: Test harness covering vulnerability, legacy-only, and new-version-only checks.
- run_test.sh / run_test.bat: Platform wrappers to execute tests.py.
- setup.sh: Convenience environment setup for Linux/macOS (creates venv and installs deps).
- requirements.txt: Python dependencies.
- Dockerfile: Container recipe for running the patched project and tests.
- auto_test.py: Auto-detects platform, runs run_test.sh or run_test.bat, and logs results.
- report.json: Structured description of each backported fix.
- logs/test_run.log: Captured output from the latest auto_test.py run.

## Setup
1) (Linux/macOS) `chmod +x setup.sh run_test.sh` then `./setup.sh`.
2) (Windows) `python -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt`.
3) Without venv: `pip install -r requirements.txt`.

## Running Tests Manually
- Linux/macOS: `bash run_test.sh`
- Windows: `run_test.bat`
- Direct Python: `python tests.py`

## Test Categories
- Vulnerability tests: Demonstrate the exploit in input_backup.py (expected failure) and confirm it is blocked in input.py (must pass).
- Old-version-only tests: Ensure patched input.py preserves legacy return types and flow (must pass).
- New-version-only tests: Ensure input.py did not pick up modern-only behaviors such as dict crawl summaries (expected failure to confirm no upgrade).

## Automatic Test Runner
- Run `python auto_test.py`. The script detects Windows vs. POSIX and calls the appropriate run_test script.
- Logs are written to logs/test_run.log with timestamps and a final line of either TEST PASSED or TEST FAILED.

## Interpreting Logs
- Each test line includes the timestamp, category, target file, test name, status, and message.
- Backup vulnerability failures are expected and do not count against the final status.
- The final status is derived from patched vulnerability checks plus legacy and new-version-only expectations.

## Backported Security Fixes (input.py)
- load_settings: replaced pickle.loads with utf-8 JSON parsing to avoid code execution while keeping the return shape intact.
- calculate_priority: removed eval; now coerces to int with safe fallback.
- log_status: parameterized SQL INSERT to stop injection without altering schema.
- run_post_processor: uses basename plus subprocess.run argument list to prevent shell injection; still invokes the script with --path.
- check_dependency: removed shell usage; still reports tool presence via return code.
