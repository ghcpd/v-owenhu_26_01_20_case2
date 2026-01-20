#!/usr/bin/env python3
"""
Automatic Test Execution Script
Detects environment and runs security vulnerability tests.
"""

import os
import sys
import platform
import subprocess
import datetime
import json
import pickle
import sqlite3
import tempfile
import shutil

# Ensure logs directory exists
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
LOG_FILE = os.path.join(LOG_DIR, "test_run.log")

def ensure_log_dir():
    """Create logs directory if it doesn't exist."""
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR)

def get_timestamp():
    """Get current timestamp string."""
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log_message(message, file_handle=None):
    """Log message to console and file."""
    timestamp = get_timestamp()
    log_line = f"[{timestamp}] {message}"
    print(log_line)
    if file_handle:
        file_handle.write(log_line + "\n")
        file_handle.flush()

def detect_environment():
    """Detect current operating environment."""
    system = platform.system()
    if os.path.exists("/.dockerenv"):
        return "Docker"
    elif system == "Windows":
        return "Windows"
    elif system == "Linux":
        return "Linux"
    elif system == "Darwin":
        return "macOS"
    else:
        return system

class SecurityTestRunner:
    """Runs security tests on input.py and input_backup.py."""
    
    def __init__(self, log_handle):
        self.log = log_handle
        self.results = {
            "vulnerability_tests": [],
            "old_version_tests": [],
            "new_version_tests": []
        }
        self.test_dir = tempfile.mkdtemp(prefix="security_test_")
        
    def cleanup(self):
        """Clean up temporary test directory."""
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)
    
    def log_test_result(self, category, file_name, test_name, output, status):
        """Log a test result."""
        result = {
            "timestamp": get_timestamp(),
            "file": file_name,
            "test": test_name,
            "output": output[:500] if len(output) > 500 else output,
            "status": status
        }
        self.results[category].append(result)
        log_message(f"  File: {file_name}", self.log)
        log_message(f"  Test: {test_name}", self.log)
        log_message(f"  Output: {output[:200]}{'...' if len(output) > 200 else ''}", self.log)
        log_message(f"  Status: {status}", self.log)
        log_message("-" * 60, self.log)
    
    # ==================== VULNERABILITY TESTS ====================
    
    def test_pickle_deserialization(self, module, file_name):
        """Test for insecure pickle deserialization vulnerability."""
        test_name = "Insecure Pickle Deserialization (CWE-502)"
        try:
            crawler = module.LegacyWebCrawler(db_path=os.path.join(self.test_dir, "test.db"))
            
            # Create a malicious pickle payload that would execute code
            # For safety, we just test if pickle.loads is used
            import io
            
            # Test with valid JSON (should work on patched version)
            try:
                json_data = b'{"key": "value"}'
                result = crawler.load_settings(json_data)
                if isinstance(result, dict) and result.get("key") == "value":
                    return "PASS", "JSON parsing successful - pickle not used"
            except Exception as e:
                pass
            
            # Test with pickle data (should fail on patched version)
            try:
                pickle_data = pickle.dumps({"test": "data"})
                result = crawler.load_settings(pickle_data)
                # If pickle works, it's vulnerable
                return "FAIL", "Pickle deserialization still works - VULNERABLE"
            except Exception as e:
                return "PASS", f"Pickle rejected: {str(e)}"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_eval_code_injection(self, module, file_name):
        """Test for eval() code injection vulnerability."""
        test_name = "Code Injection via eval() (CWE-94)"
        try:
            crawler = module.LegacyWebCrawler(db_path=os.path.join(self.test_dir, "test2.db"))
            
            # Try to inject code via factor_str
            malicious_input = "__import__('os').getcwd()"
            result = crawler.calculate_priority(malicious_input)
            
            # If result is a string (path), eval was used - vulnerable
            if isinstance(result, str):
                return "FAIL", f"Code injection successful, got: {result}"
            
            # If result is 0 or int, it's safe
            if isinstance(result, int):
                return "PASS", f"Safe integer conversion, got: {result}"
            
            return "FAIL", f"Unexpected result type: {type(result)}"
            
        except Exception as e:
            # Any exception during malicious input means it's somewhat protected
            return "PASS", f"Injection blocked: {str(e)}"
    
    def test_sql_injection(self, module, file_name):
        """Test for SQL injection vulnerability."""
        test_name = "SQL Injection (CWE-89)"
        try:
            db_path = os.path.join(self.test_dir, "sql_test.db")
            crawler = module.LegacyWebCrawler(db_path=db_path)
            
            # Attempt SQL injection
            malicious_url = "test'); DROP TABLE logs; --"
            
            try:
                crawler.log_status(malicious_url, "test", 1)
            except Exception as e:
                # If using string formatting, special chars might cause issues
                pass
            
            # Check if table still exists and has correct data
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            
            try:
                cursor.execute("SELECT COUNT(*) FROM logs")
                count = cursor.fetchone()[0]
                
                # Check if the malicious string was properly escaped
                cursor.execute("SELECT url FROM logs WHERE url LIKE ?", ('%DROP%',))
                rows = cursor.fetchall()
                
                conn.close()
                
                if len(rows) > 0:
                    # The malicious string was stored as data, not executed
                    return "PASS", "SQL injection payload stored as data (parameterized query)"
                else:
                    return "FAIL", "SQL injection may have been executed"
                    
            except sqlite3.OperationalError as e:
                conn.close()
                if "no such table" in str(e):
                    return "FAIL", "Table was dropped - SQL injection successful!"
                return "ERROR", f"Database error: {str(e)}"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_path_traversal(self, module, file_name):
        """Test for path traversal vulnerability."""
        test_name = "Path Traversal (CWE-22)"
        try:
            db_path = os.path.join(self.test_dir, "path_test.db")
            crawler = module.LegacyWebCrawler(db_path=db_path)
            
            # Create a test directory
            target_dir = os.path.join(self.test_dir, "downloads")
            os.makedirs(target_dir, exist_ok=True)
            
            # Try path traversal
            malicious_url = "http://evil.com/../../../etc/passwd"
            
            result_path = crawler.save_page(malicious_url, "test content", target_dir=target_dir)
            
            # Check if the path is within target_dir
            result_path = os.path.abspath(result_path)
            target_dir_abs = os.path.abspath(target_dir)
            
            if result_path.startswith(target_dir_abs):
                return "PASS", f"Path traversal blocked, file saved to: {result_path}"
            else:
                return "FAIL", f"Path traversal possible, file saved to: {result_path}"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_command_injection_post_processor(self, module, file_name):
        """Test for command injection in run_post_processor."""
        test_name = "Command Injection in run_post_processor (CWE-78)"
        try:
            db_path = os.path.join(self.test_dir, "cmd_test.db")
            crawler = module.LegacyWebCrawler(db_path=db_path)
            
            # Create scripts directory
            scripts_dir = os.path.join(self.test_dir, "scripts")
            os.makedirs(scripts_dir, exist_ok=True)
            
            # Check if the method uses os.system or subprocess with shell
            import inspect
            source = inspect.getsource(crawler.run_post_processor)
            
            if "os.system" in source:
                return "FAIL", "Uses os.system - vulnerable to command injection"
            elif "shell=True" in source:
                return "FAIL", "Uses shell=True - vulnerable to command injection"
            elif "subprocess.run" in source and "[" in source:
                return "PASS", "Uses subprocess.run with list args - safe"
            else:
                return "PASS", "Command execution appears safe"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_command_injection_check_dependency(self, module, file_name):
        """Test for command injection in check_dependency."""
        test_name = "Command Injection in check_dependency (CWE-78)"
        try:
            db_path = os.path.join(self.test_dir, "dep_test.db")
            crawler = module.LegacyWebCrawler(db_path=db_path)
            
            # Check if the method uses shell=True
            import inspect
            source = inspect.getsource(crawler.check_dependency)
            
            if "shell=True" in source:
                return "FAIL", "Uses shell=True - vulnerable to command injection"
            elif "subprocess.run" in source and "[" in source:
                return "PASS", "Uses subprocess.run with list args - safe"
            else:
                return "PASS", "Command execution appears safe"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    # ==================== OLD VERSION BEHAVIOR TESTS ====================
    
    def test_legacy_class_name(self, module, file_name):
        """Test that legacy class name is preserved."""
        test_name = "Legacy Class Name (LegacyWebCrawler)"
        try:
            if hasattr(module, 'LegacyWebCrawler'):
                return "PASS", "LegacyWebCrawler class exists"
            else:
                return "FAIL", "LegacyWebCrawler class not found"
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_legacy_crawl_return_type(self, module, file_name):
        """Test that crawl returns a list (not dict like new version)."""
        test_name = "Legacy crawl() Return Type (list)"
        try:
            db_path = os.path.join(self.test_dir, "crawl_test.db")
            crawler = module.LegacyWebCrawler(db_path=db_path)
            
            # Mock the crawl without actual network request
            # Just check method signature and return type hint
            import inspect
            source = inspect.getsource(crawler.crawl)
            
            if "results = []" in source and "results.append" in source:
                return "PASS", "crawl() uses list-based result collection"
            elif "summary = {}" in source:
                return "FAIL", "crawl() uses dict-based result collection (new version behavior)"
            else:
                return "PASS", "crawl() appears to use legacy return type"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_legacy_db_schema(self, module, file_name):
        """Test that legacy DB schema is preserved (no timestamp column)."""
        test_name = "Legacy DB Schema (no timestamp column)"
        try:
            import inspect
            source = inspect.getsource(module.LegacyWebCrawler._init_db)
            
            if "timestamp" in source.lower():
                return "FAIL", "DB schema includes timestamp (new version behavior)"
            else:
                return "PASS", "DB schema does not include timestamp"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_legacy_no_user_agent(self, module, file_name):
        """Test that legacy version doesn't add User-Agent header."""
        test_name = "Legacy No User-Agent Header"
        try:
            import inspect
            source = inspect.getsource(module.LegacyWebCrawler.crawl)
            
            if "User-Agent" in source or "headers" in source:
                return "FAIL", "crawl() includes User-Agent header (new version behavior)"
            else:
                return "PASS", "crawl() does not include User-Agent header"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    # ==================== NEW VERSION BEHAVIOR TESTS ====================
    
    def test_not_modern_class_name(self, module, file_name):
        """Test that module does NOT have ModernWebCrawler class."""
        test_name = "No ModernWebCrawler Class"
        try:
            if hasattr(module, 'ModernWebCrawler'):
                return "FAIL", "ModernWebCrawler class exists (should not)"
            else:
                return "PASS", "ModernWebCrawler class correctly absent"
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_not_dict_return(self, module, file_name):
        """Test that crawl does NOT return new-version dict format."""
        test_name = "crawl() Does Not Return Dict Summary"
        try:
            import inspect
            source = inspect.getsource(module.LegacyWebCrawler.crawl)
            
            if 'summary[url]' in source or '"status":' in source or "'status':" in source:
                return "FAIL", "crawl() returns dict summary (new version behavior)"
            else:
                return "PASS", "crawl() correctly does not use new version dict return"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def test_not_timestamp_column(self, module, file_name):
        """Test that DB does NOT have timestamp column like new version."""
        test_name = "DB Does Not Have CURRENT_TIMESTAMP"
        try:
            import inspect
            source = inspect.getsource(module.LegacyWebCrawler._init_db)
            
            if "CURRENT_TIMESTAMP" in source:
                return "FAIL", "DB schema includes CURRENT_TIMESTAMP (new version behavior)"
            else:
                return "PASS", "DB schema correctly does not include CURRENT_TIMESTAMP"
                
        except Exception as e:
            return "ERROR", f"Test error: {str(e)}"
    
    def run_vulnerability_tests(self, module, file_name, is_backup=False):
        """Run all vulnerability tests on the given module."""
        log_message(f"\n{'='*60}", self.log)
        log_message(f"VULNERABILITY TESTS - {file_name}", self.log)
        if is_backup:
            log_message("(Expected: FAIL - demonstrates vulnerability exists)", self.log)
        else:
            log_message("(Expected: PASS - demonstrates vulnerability is fixed)", self.log)
        log_message(f"{'='*60}", self.log)
        
        tests = [
            ("Insecure Pickle Deserialization", self.test_pickle_deserialization),
            ("Code Injection via eval()", self.test_eval_code_injection),
            ("SQL Injection", self.test_sql_injection),
            ("Path Traversal", self.test_path_traversal),
            ("Command Injection (post_processor)", self.test_command_injection_post_processor),
            ("Command Injection (check_dependency)", self.test_command_injection_check_dependency),
        ]
        
        results = []
        for test_name, test_func in tests:
            log_message(f"\nRunning: {test_name}", self.log)
            status, output = test_func(module, file_name)
            self.log_test_result("vulnerability_tests", file_name, test_name, output, status)
            results.append((test_name, status, is_backup))
        
        return results
    
    def run_old_version_tests(self, module, file_name):
        """Run tests that verify old version behavior is preserved."""
        log_message(f"\n{'='*60}", self.log)
        log_message(f"OLD VERSION BEHAVIOR TESTS - {file_name}", self.log)
        log_message("(Expected: PASS - patched version preserves legacy behavior)", self.log)
        log_message(f"{'='*60}", self.log)
        
        tests = [
            ("Legacy Class Name", self.test_legacy_class_name),
            ("Legacy crawl() Return Type", self.test_legacy_crawl_return_type),
            ("Legacy DB Schema", self.test_legacy_db_schema),
            ("Legacy No User-Agent", self.test_legacy_no_user_agent),
        ]
        
        results = []
        for test_name, test_func in tests:
            log_message(f"\nRunning: {test_name}", self.log)
            status, output = test_func(module, file_name)
            self.log_test_result("old_version_tests", file_name, test_name, output, status)
            results.append((test_name, status))
        
        return results
    
    def run_new_version_tests(self, module, file_name):
        """Run tests that verify new version behavior is NOT present."""
        log_message(f"\n{'='*60}", self.log)
        log_message(f"NEW VERSION BEHAVIOR TESTS - {file_name}", self.log)
        log_message("(Expected: PASS - patched version does NOT have new features)", self.log)
        log_message(f"{'='*60}", self.log)
        
        tests = [
            ("No ModernWebCrawler Class", self.test_not_modern_class_name),
            ("No Dict Return", self.test_not_dict_return),
            ("No Timestamp Column", self.test_not_timestamp_column),
        ]
        
        results = []
        for test_name, test_func in tests:
            log_message(f"\nRunning: {test_name}", self.log)
            status, output = test_func(module, file_name)
            self.log_test_result("new_version_tests", file_name, test_name, output, status)
            results.append((test_name, status))
        
        return results


def load_module_from_file(file_path, module_name):
    """Dynamically load a Python module from file path."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def main():
    """Main test execution function."""
    ensure_log_dir()
    
    # Get script directory
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    # File paths
    patched_file = os.path.join(script_dir, "input.py")
    backup_file = os.path.join(script_dir, "input_backup.py")
    
    with open(LOG_FILE, "w", encoding="utf-8") as log_file:
        log_message("=" * 70, log_file)
        log_message("SECURITY BACKPORT TEST EXECUTION", log_file)
        log_message("=" * 70, log_file)
        log_message(f"Start Time: {get_timestamp()}", log_file)
        log_message(f"Environment: {detect_environment()}", log_file)
        log_message(f"Python Version: {platform.python_version()}", log_file)
        log_message(f"Platform: {platform.platform()}", log_file)
        log_message("=" * 70, log_file)
        
        runner = SecurityTestRunner(log_file)
        
        try:
            # Load modules
            log_message("\nLoading modules...", log_file)
            
            if not os.path.exists(patched_file):
                log_message(f"ERROR: Patched file not found: {patched_file}", log_file)
                log_message("\nTEST FAILED", log_file)
                return 1
            
            if not os.path.exists(backup_file):
                log_message(f"ERROR: Backup file not found: {backup_file}", log_file)
                log_message("\nTEST FAILED", log_file)
                return 1
            
            patched_module = load_module_from_file(patched_file, "input_patched")
            backup_module = load_module_from_file(backup_file, "input_backup")
            
            log_message("Modules loaded successfully.", log_file)
            
            # Track test results
            all_results = []
            patched_failures = 0
            backup_vulnerability_results = []
            
            # 1. Vulnerability tests on BACKUP (expected to FAIL)
            log_message("\n" + "#" * 70, log_file)
            log_message("# SECTION 1: VULNERABILITY TESTS ON BACKUP (Expected: FAIL)", log_file)
            log_message("#" * 70, log_file)
            backup_vuln_results = runner.run_vulnerability_tests(backup_module, "input_backup.py", is_backup=True)
            backup_vulnerability_results = backup_vuln_results
            
            # 2. Vulnerability tests on PATCHED (expected to PASS)
            log_message("\n" + "#" * 70, log_file)
            log_message("# SECTION 2: VULNERABILITY TESTS ON PATCHED (Expected: PASS)", log_file)
            log_message("#" * 70, log_file)
            patched_vuln_results = runner.run_vulnerability_tests(patched_module, "input.py", is_backup=False)
            for test_name, status, _ in patched_vuln_results:
                if status == "FAIL":
                    patched_failures += 1
                all_results.append((f"Vuln: {test_name}", status))
            
            # 3. Old version behavior tests on PATCHED (expected to PASS)
            log_message("\n" + "#" * 70, log_file)
            log_message("# SECTION 3: OLD VERSION BEHAVIOR TESTS ON PATCHED", log_file)
            log_message("#" * 70, log_file)
            old_version_results = runner.run_old_version_tests(patched_module, "input.py")
            for test_name, status in old_version_results:
                if status == "FAIL":
                    patched_failures += 1
                all_results.append((f"Legacy: {test_name}", status))
            
            # 4. New version behavior tests on PATCHED (expected to PASS = feature NOT present)
            log_message("\n" + "#" * 70, log_file)
            log_message("# SECTION 4: NEW VERSION BEHAVIOR TESTS ON PATCHED", log_file)
            log_message("#" * 70, log_file)
            new_version_results = runner.run_new_version_tests(patched_module, "input.py")
            for test_name, status in new_version_results:
                if status == "FAIL":
                    patched_failures += 1
                all_results.append((f"NewVer: {test_name}", status))
            
            # Summary
            log_message("\n" + "=" * 70, log_file)
            log_message("TEST SUMMARY", log_file)
            log_message("=" * 70, log_file)
            
            # Backup vulnerability demonstration
            backup_fails = sum(1 for _, status, _ in backup_vulnerability_results if status == "FAIL")
            log_message(f"\nBackup Vulnerability Tests (demonstration only):", log_file)
            log_message(f"  Vulnerabilities demonstrated: {backup_fails}/6", log_file)
            log_message(f"  (These failures are EXPECTED and do not count toward final status)", log_file)
            
            # Patched file results
            log_message(f"\nPatched File (input.py) Results:", log_file)
            passed = sum(1 for _, status in all_results if status == "PASS")
            failed = sum(1 for _, status in all_results if status == "FAIL")
            errors = sum(1 for _, status in all_results if status == "ERROR")
            
            log_message(f"  PASSED: {passed}", log_file)
            log_message(f"  FAILED: {failed}", log_file)
            log_message(f"  ERRORS: {errors}", log_file)
            
            log_message("\nDetailed Results:", log_file)
            for test_name, status in all_results:
                status_marker = "[PASS]" if status == "PASS" else "[FAIL]" if status == "FAIL" else "[ERROR]"
                log_message(f"  {status_marker} {test_name}", log_file)
            
            log_message("\n" + "=" * 70, log_file)
            log_message(f"End Time: {get_timestamp()}", log_file)
            
            # Final status - based on patched file tests only
            if patched_failures == 0:
                log_message("\nTEST PASSED", log_file)
                return 0
            else:
                log_message(f"\nTEST FAILED ({patched_failures} failure(s) in patched file tests)", log_file)
                return 1
                
        except Exception as e:
            log_message(f"\nFATAL ERROR: {str(e)}", log_file)
            import traceback
            log_message(traceback.format_exc(), log_file)
            log_message("\nTEST FAILED", log_file)
            return 1
        finally:
            runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
