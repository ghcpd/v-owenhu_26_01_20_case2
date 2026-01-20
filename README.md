# Security Backport Project - LegacyWebCrawler

## Overview

This project contains security backports for a legacy web crawler application. Security vulnerabilities identified in the original code have been patched while preserving all legacy functionality and APIs.

## Project Structure

```
.
├── input.py                 # Patched version with security fixes
├── input_backup.py          # Original vulnerable version (backup)
├── new_version.py           # Reference modern version (shows all fixes)
├── auto_test.py             # Automated test execution script
├── report.json              # Detailed vulnerability and fix documentation
├── requirements.txt         # Python dependencies
├── Dockerfile               # Docker container setup
├── setup.sh                 # Linux/macOS environment setup script
├── run_test.sh              # Linux/macOS test execution script
├── run_test.bat             # Windows test execution script
├── logs/
│   └── test_run.log         # Test execution logs with timestamps
├── downloads/               # Directory for downloaded pages
└── scripts/                 # Directory for post-processor scripts
```

## Files Description

### Core Files

- **input.py**: The patched version with security fixes applied. This is the main file to use in production.
- **input_backup.py**: Exact copy of the original vulnerable version, kept for demonstration and testing purposes.
- **new_version.py**: Reference implementation showing how a modern version would look with additional security features.

### Testing Files

- **auto_test.py**: Comprehensive automated testing script that:
  - Detects current environment (Windows/Linux/Docker)
  - Runs three types of tests (vulnerability, legacy, new-version)
  - Generates detailed logs with timestamps
  - Provides clear PASS/FAIL status

### Environment Files

- **requirements.txt**: Python package dependencies
- **Dockerfile**: Container image definition for Docker deployment
- **setup.sh**: Automated environment setup for Linux/macOS
- **run_test.sh**: Test execution wrapper for Linux/macOS
- **run_test.bat**: Test execution wrapper for Windows

### Documentation Files

- **report.json**: Structured documentation of all vulnerabilities, fixes, and preservation of legacy behavior
- **README.md**: This file

## Security Vulnerabilities Fixed

### 1. Arbitrary Code Execution (CRITICAL)
- **Location**: `calculate_priority()` method, line 24-27
- **Vulnerability**: Uses `eval()` to execute arbitrary Python code
- **Fix**: Replaced with safe AST parsing that only allows arithmetic operations
- **Legacy Behavior**: Still evaluates arithmetic expressions like "5 + 5" correctly

### 2. SQL Injection (CRITICAL)
- **Location**: `log_status()` method, line 31
- **Vulnerability**: String formatting in SQL queries allows injection attacks
- **Fix**: Replaced with parameterized queries using `?` placeholders
- **Legacy Behavior**: Database logging works identically for legitimate inputs

### 3. Command Injection - os.system (CRITICAL)
- **Location**: `run_post_processor()` method, line 50-51
- **Vulnerability**: `os.system()` with string formatting allows command injection
- **Fix**: Replaced with `subprocess.run()` using list arguments and `shell=False`
- **Legacy Behavior**: Script execution works identically for legitimate scripts

### 4. Command Injection - shell=True (HIGH)
- **Location**: `check_dependency()` method, line 54
- **Vulnerability**: `subprocess.run()` with `shell=True` allows command injection
- **Fix**: Changed to `shell=False` with list arguments
- **Legacy Behavior**: Dependency checking works identically for legitimate tool names

### 5. Insecure Deserialization (HIGH) - NOT PATCHED
- **Location**: `load_settings()` method, line 20-21
- **Vulnerability**: `pickle.loads()` can execute arbitrary code during deserialization
- **Status**: **Intentionally not patched** to preserve API compatibility
- **Reason**: The new version uses JSON instead of pickle, which is a breaking API change
- **Mitigation**: Only accept settings from trusted sources

## Environment Setup

### Windows

1. **Install Python 3.7+** if not already installed
2. **Install dependencies**:
   ```cmd
   pip install -r requirements.txt
   ```
3. **Run tests**:
   ```cmd
   run_test.bat
   ```
   Or directly:
   ```cmd
   python auto_test.py
   ```

### Linux/macOS

1. **Run the setup script**:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```
2. **Activate virtual environment**:
   ```bash
   source venv/bin/activate
   ```
3. **Run tests**:
   ```bash
   ./run_test.sh
   ```
   Or directly:
   ```bash
   python3 auto_test.py
   ```

### Docker

1. **Build the image**:
   ```bash
   docker build -t security-backport-test .
   ```
2. **Run tests in container**:
   ```bash
   docker run security-backport-test
   ```
3. **Extract logs** (optional):
   ```bash
   docker run --name test-run security-backport-test
   docker cp test-run:/app/logs/test_run.log ./logs/
   ```

## Running Tests

### Automated Testing with auto_test.py

The `auto_test.py` script automatically runs three types of tests:

#### 1. Vulnerability Tests
Tests that security vulnerabilities are present in backup and fixed in patched version.

**Backup Version (Expected to FAIL)**:
- Demonstrates vulnerabilities exist in the original code
- These failures are expected and do NOT count toward pass/fail status
- For demonstration purposes only

**Patched Version (Must PASS)**:
- Verifies that vulnerabilities are fixed
- These results DETERMINE the final pass/fail status
- Must all pass for successful backport

#### 2. Legacy Behavior Tests (Must PASS)
- Verify arithmetic expressions still work
- Database logging functions correctly
- File saving works as before
- Subprocess execution functions properly
- All original functionality preserved

#### 3. New-Version-Only Tests (Must PASS = Feature NOT Present)
- Verify JSON settings support is NOT added (still uses pickle)
- Verify path traversal validation is NOT added
- Verify enhanced filename sanitization is NOT added
- Passing these tests means legacy behavior is correctly preserved

### Test Execution

Run the automated tests:
```bash
python auto_test.py
```

The script will:
1. Detect your operating system (Windows/Linux/macOS)
2. Run all three test categories
3. Generate detailed logs in `logs/test_run.log`
4. Display final status: **TEST PASSED** or **TEST FAILED**

### Understanding Test Results

**Success Criteria**:
- All vulnerability tests on patched version must PASS
- All legacy behavior tests must PASS
- All new-version tests must PASS (meaning features are NOT present)
- Backup failures are expected and do NOT count toward success

**Test Log Format**:
```
[2026-01-20 13:34:17] TEST: <Test Name>
[2026-01-20 13:34:17] FILE: <File Being Tested>
[2026-01-20 13:34:17] STATUS: PASS/FAIL
[2026-01-20 13:34:17] OUTPUT: <Detailed Result>
```

**Final Status**:
```
FINAL STATUS: TEST PASSED
All security patches applied successfully!
Legacy behavior preserved!
No new-version features added!
```

Or:
```
FINAL STATUS: TEST FAILED
Found X failure(s) in patched version
```

### Checking Logs

View the complete test log:
```bash
# Linux/macOS
cat logs/test_run.log

# Windows
type logs\test_run.log
```

The log includes:
- Timestamp for each test
- File being tested
- Test name and description
- Detailed output
- Final summary with pass/fail counts
- Critical metrics separating backup vs patched failures

## Manual Testing

You can also test the patched version manually:

```python
from input import LegacyWebCrawler

# Create crawler instance
crawler = LegacyWebCrawler("test.db")

# Test arithmetic evaluation (should work)
priority = crawler.calculate_priority("5 + 5")
print(f"Priority: {priority}")  # Should print: 10

# Test malicious code execution (should be blocked)
try:
    result = crawler.calculate_priority("__import__('os').system('echo hack')")
    print(f"Result: {result}")  # Should print: 1 (default, code blocked)
except Exception as e:
    print(f"Blocked: {e}")

# Test SQL injection protection
crawler.log_status("test'); DROP TABLE logs; --", "Success", 5)
# Should safely escape the SQL injection attempt

# Test command injection protection
try:
    crawler.run_post_processor("test.py; malicious", "file.txt")
except Exception as e:
    print(f"Command injection blocked: {e}")
```

## Security Patch Details

### Patch 1: Safe Expression Evaluation

**Before**:
```python
def calculate_priority(self, factor_str):
    return eval(factor_str)  # VULNERABLE
```

**After**:
```python
def calculate_priority(self, factor_str):
    try:
        try:
            return ast.literal_eval(factor_str)
        except:
            parsed = ast.parse(factor_str, mode='eval')
            # Validate only safe operations (arithmetic)
            for node in ast.walk(parsed):
                if not isinstance(node, safe_arithmetic_nodes):
                    raise ValueError("Unsafe operation")
            return eval(compile(parsed, '<string>', 'eval'), {"__builtins__": {}}, {})
    except:
        return 1
```

**Preservation**: Arithmetic expressions like "5 + 5" still work correctly.

### Patch 2: Parameterized SQL Queries

**Before**:
```python
query = "INSERT INTO logs (url, status, priority) VALUES ('%s', '%s', %d)" % (url, status, priority)
cursor.execute(query)  # VULNERABLE
```

**After**:
```python
cursor.execute("INSERT INTO logs (url, status, priority) VALUES (?, ?, ?)", (url, status, priority))
```

**Preservation**: Database schema and logging behavior unchanged.

### Patch 3: Safe Subprocess Execution

**Before**:
```python
cmd = "python3 scripts/%s --path %s" % (script_name, file_path)
os.system(cmd)  # VULNERABLE
```

**After**:
```python
cmd = ["python3", "scripts/" + script_name, "--path", file_path]
subprocess.run(cmd, shell=False)
```

**Preservation**: Script execution with arguments works identically.

### Patch 4: Shell Injection Prevention

**Before**:
```python
subprocess.run("which " + tool_name, shell=True, capture_output=True)  # VULNERABLE
```

**After**:
```python
subprocess.run(["which", tool_name], shell=False, capture_output=True)
```

**Preservation**: Tool detection works identically for legitimate tool names.

## Limitations and Considerations

1. **Pickle Deserialization**: The `load_settings()` method still uses pickle for API compatibility. Only accept settings from trusted sources.

2. **Windows Compatibility**: Some features (like `which` command) may not work on Windows but the code handles this gracefully.

3. **Legacy APIs**: All original APIs are preserved. No new features, validation, or error handling beyond security requirements.

4. **Minimal Changes**: Only security-critical code was modified. No refactoring or style changes.

## Production Deployment

To use the patched version in production:

1. **Replace the original file** with `input.py`
2. **Keep a backup** of the original (already done as `input_backup.py`)
3. **Test thoroughly** in your environment before deploying
4. **Monitor for issues** related to the patches
5. **Plan migration** to the new version (`new_version.py`) for complete security

## Support and Issues

For questions or issues:
1. Check `report.json` for detailed vulnerability information
2. Review `logs/test_run.log` for test execution details
3. Compare `input_backup.py` vs `input.py` for patch differences
4. Refer to `new_version.py` for modern implementation reference

## License

This is a security backport project for demonstration and educational purposes.

## Summary

This backport successfully:
- ✓ Fixes 4 critical/high severity vulnerabilities
- ✓ Preserves all legacy functionality
- ✓ Maintains API compatibility
- ✓ Provides comprehensive testing
- ✓ Documents all changes thoroughly
- ✓ Creates minimal, targeted patches

**Result**: A secure legacy application that maintains backward compatibility while addressing critical security issues.
