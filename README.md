# Security Backport for LegacyWebCrawler

This project contains security patches backported from `new_version.py` to `input.py`, preserving all legacy functionality while fixing critical security vulnerabilities.

## Overview

The original `input.py` contained 6 security vulnerabilities that were addressed in the newer version of the code. This backport applies minimal, targeted fixes to address these vulnerabilities without changing the legacy API or behavior.

## Generated Files

| File | Purpose |
|------|---------|
| `input.py` | Patched source file with security fixes |
| `input_backup.py` | Exact backup of original vulnerable code |
| `new_version.py` | Reference file showing new version implementation |
| `report.json` | Detailed vulnerability report in JSON format |
| `auto_test.py` | Automatic test execution script |
| `run_test.bat` | Windows test runner script |
| `run_test.sh` | Linux/macOS test runner script |
| `setup.sh` | Environment setup script for Linux/macOS |
| `requirements.txt` | Python package dependencies |
| `Dockerfile` | Container configuration for Docker |
| `logs/test_run.log` | Test execution log (generated after running tests) |

## Security Vulnerabilities Fixed

### 1. Insecure Deserialization (CWE-502) - CRITICAL
- **Location**: `load_settings()` method
- **Issue**: Used `pickle.loads()` which can execute arbitrary code
- **Fix**: Replaced with `json.loads()` for safe data parsing
- **Legacy Preserved**: Same function signature and return behavior

### 2. Code Injection via eval() (CWE-94) - CRITICAL
- **Location**: `calculate_priority()` method
- **Issue**: Used `eval()` on user input allowing arbitrary code execution
- **Fix**: Replaced with safe `int()` conversion with error handling
- **Legacy Preserved**: Returns integer priority, invalid inputs return 0

### 3. SQL Injection (CWE-89) - HIGH
- **Location**: `log_status()` method
- **Issue**: Used string formatting in SQL queries
- **Fix**: Replaced with parameterized queries using `?` placeholders
- **Legacy Preserved**: Same data is inserted into the same table structure

### 4. Path Traversal (CWE-22) - MEDIUM
- **Location**: `save_page()` method
- **Issue**: Did not sanitize filenames derived from URLs
- **Fix**: Added `os.path.basename()` to prevent directory traversal
- **Legacy Preserved**: Same URL-to-filename transformation logic

### 5. Command Injection in run_post_processor (CWE-78) - CRITICAL
- **Location**: `run_post_processor()` method
- **Issue**: Used `os.system()` with string formatting
- **Fix**: Replaced with `subprocess.run()` using list arguments
- **Legacy Preserved**: Same script execution behavior

### 6. Command Injection in check_dependency (CWE-78) - HIGH
- **Location**: `check_dependency()` method
- **Issue**: Used `shell=True` with string concatenation
- **Fix**: Removed shell execution, use list arguments
- **Legacy Preserved**: Same dependency checking behavior

## Environment Setup

### Windows

```cmd
REM Install dependencies
pip install -r requirements.txt

REM Create necessary directories
mkdir logs scripts downloads
```

### Linux/macOS

```bash
# Run setup script
chmod +x setup.sh
./setup.sh

# Or manually:
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
mkdir -p logs scripts downloads
```

### Docker

```bash
# Build the image
docker build -t security-backport .

# Run tests in container
docker run --rm security-backport
```

## Running Tests

### Automatic Testing with auto_test.py

The `auto_test.py` script automatically detects your environment and runs all tests:

```bash
# Windows
python auto_test.py

# Linux/macOS
python3 auto_test.py
```

### Using Platform-Specific Scripts

```bash
# Windows
run_test.bat

# Linux/macOS
chmod +x run_test.sh
./run_test.sh
```

## Test Types

### 1. Vulnerability Tests

These tests verify that security vulnerabilities are properly fixed:

- **On `input_backup.py`**: Expected to **FAIL** (demonstrates vulnerabilities exist)
- **On patched `input.py`**: Expected to **PASS** (demonstrates fixes work)

Tests include:
- Insecure Pickle Deserialization
- Code Injection via eval()
- SQL Injection
- Path Traversal
- Command Injection (post_processor)
- Command Injection (check_dependency)

### 2. Old Version Behavior Tests

These tests verify that legacy functionality is preserved:

- Expected to **PASS** on patched `input.py`

Tests include:
- Legacy class name (`LegacyWebCrawler`)
- Legacy `crawl()` return type (list)
- Legacy DB schema (no timestamp column)
- No User-Agent header

### 3. New Version Behavior Tests

These tests verify that new version features are **NOT** accidentally added:

- Expected to **PASS** on patched `input.py` (meaning features are absent)

Tests include:
- No `ModernWebCrawler` class
- No dict return from `crawl()`
- No `CURRENT_TIMESTAMP` in DB schema

## Interpreting Test Results

### Log Location

All test output is saved to: `logs/test_run.log`

### Final Status

At the end of the log file, you will see one of:

- **`TEST PASSED`**: All patched file tests passed successfully
- **`TEST FAILED`**: One or more tests on the patched file failed

### Important Notes

1. **Backup test failures are EXPECTED**: The backup file tests are meant to demonstrate that vulnerabilities exist in the original code. These failures do NOT count toward the final pass/fail status.

2. **Only patched file tests determine success**: The final TEST PASSED/FAILED status is based solely on tests run against the patched `input.py`.

3. **Test output format**: Each test result includes:
   - Timestamp
   - File name being tested
   - Test/issue name
   - Test output details
   - Status (PASS/FAIL/ERROR)

## Example Log Output

```
[2026-01-20 10:30:45] ======================================================================
[2026-01-20 10:30:45] SECURITY BACKPORT TEST EXECUTION
[2026-01-20 10:30:45] ======================================================================
[2026-01-20 10:30:45] Start Time: 2026-01-20 10:30:45
[2026-01-20 10:30:45] Environment: Windows
...
[2026-01-20 10:30:46] TEST SUMMARY
[2026-01-20 10:30:46] ======================================================================
[2026-01-20 10:30:46] Patched File (input.py) Results:
[2026-01-20 10:30:46]   PASSED: 13
[2026-01-20 10:30:46]   FAILED: 0
[2026-01-20 10:30:46]   ERRORS: 0
...
[2026-01-20 10:30:46] TEST PASSED
```

## Verification

To manually verify the patches work correctly:

1. Review `report.json` for detailed vulnerability information
2. Compare `input.py` with `input_backup.py` to see exact changes
3. Run `auto_test.py` and check `logs/test_run.log`
4. Verify the log ends with `TEST PASSED`

## Notes

- All changes are minimal and focused solely on security fixes
- Class name remains `LegacyWebCrawler` (not `ModernWebCrawler`)
- Return types are preserved (list for `crawl()`, not dict)
- No new features added (no User-Agent header, no timestamp column)
- Legacy API signatures preserved for all methods
