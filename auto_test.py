#!/usr/bin/env python3
"""
Automated Security Backport Testing Suite

This script automatically detects the environment and runs comprehensive tests:
1. Vulnerability Tests - Verify backup has vulnerabilities, patched version is secure
2. Old-Version Tests - Verify legacy behavior is preserved
3. New-Version Tests - Verify new features are NOT present in patched version

Test Results: logs/test_run.log with final status TEST PASSED or TEST FAILED
"""

import os
import sys
import json
import sqlite3
import subprocess
import platform
import tempfile
from datetime import datetime


class TestRunner:
    def __init__(self):
        self.log_file = os.path.join("logs", "test_run.log")
        self.test_results = []
        self.start_time = datetime.now()
        
        # Ensure logs directory exists
        os.makedirs("logs", exist_ok=True)
        
        # Open log file
        self.log_handle = open(self.log_file, "w", encoding="utf-8")
        self.log(f"=== Security Backport Automated Test Suite ===")
        self.log(f"Start Time: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        self.log(f"Platform: {platform.system()} {platform.release()}")
        self.log(f"Python: {sys.version}")
        self.log("")
    
    def log(self, message):
        """Write to both console and log file"""
        print(message)
        self.log_handle.write(message + "\n")
        self.log_handle.flush()
    
    def log_test_result(self, test_type, file_name, test_name, output, passed):
        """Log individual test result with timestamp"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        status = "PASS" if passed else "FAIL"
        
        self.log(f"[{timestamp}] [{test_type}] {file_name} - {test_name}")
        self.log(f"  Status: {status}")
        if output:
            self.log(f"  Output: {output}")
        self.log("")
        
        self.test_results.append({
            "type": test_type,
            "file": file_name,
            "test": test_name,
            "passed": passed,
            "timestamp": timestamp
        })
    
    def run_vulnerability_tests(self):
        """Test that vulnerabilities exist in backup and are fixed in patched version"""
        self.log("=" * 60)
        self.log("PHASE 1: VULNERABILITY TESTS")
        self.log("=" * 60)
        self.log("")
        
        # Test 1: Pickle vulnerability in backup (SHOULD FAIL - vulnerability exists)
        self.log("--- Test 1.1: Pickle Deserialization Vulnerability (Backup) ---")
        try:
            from input_backup import LegacyWebCrawler as BackupCrawler
            import pickle
            
            # Try to load a malicious pickle (we'll use a safe test)
            test_data = pickle.dumps({"test": "data"})
            crawler = BackupCrawler()
            result = crawler.load_settings(test_data)
            
            # Backup should use pickle (vulnerable)
            vuln_exists = True  # If it accepts pickle, vulnerability exists
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "Pickle deserialization", 
                                "Accepts pickle format (VULNERABLE - Expected)", 
                                False)  # False = vulnerability exists (expected for backup)
        except Exception as e:
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "Pickle deserialization", 
                                f"Error: {e}", 
                                False)
        
        # Test 1.2: Pickle vulnerability in patched (SHOULD PASS - fixed)
        self.log("--- Test 1.2: Pickle Deserialization Vulnerability (Patched) ---")
        try:
            from input import LegacyWebCrawler as PatchedCrawler
            
            # Patched version should use JSON
            test_data = json.dumps({"test": "data"})
            crawler = PatchedCrawler()
            result = crawler.load_settings(test_data)
            
            # Try to verify it rejects pickle
            try:
                import pickle
                pickle_data = pickle.dumps({"test": "data"})
                crawler.load_settings(pickle_data)
                # If this works, patch failed
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Pickle deserialization", 
                                    "Still accepts pickle (PATCH FAILED)", 
                                    False)
            except:
                # Good - it should reject pickle
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Pickle deserialization", 
                                    "Rejects pickle, uses JSON (FIXED)", 
                                    True)
        except Exception as e:
            self.log_test_result("VULN-PATCHED", "input.py", 
                                "Pickle deserialization", 
                                f"Error: {e}", 
                                False)
        
        # Test 2: eval() vulnerability
        self.log("--- Test 2.1: eval() Code Injection (Backup) ---")
        try:
            from input_backup import LegacyWebCrawler as BackupCrawler
            crawler = BackupCrawler()
            
            # Backup should execute dangerous eval
            dangerous_code = "__import__('os').system('echo vulnerable')"
            try:
                result = crawler.calculate_priority(dangerous_code)
                # If this executes without error, vulnerable
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "eval() code injection", 
                                    "Executes arbitrary code (VULNERABLE - Expected)", 
                                    False)
            except:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "eval() code injection", 
                                    "Unexpected: code blocked", 
                                    True)
        except Exception as e:
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "eval() code injection", 
                                f"Error: {e}", 
                                False)
        
        # Test 2.2: eval() patched
        self.log("--- Test 2.2: eval() Code Injection (Patched) ---")
        try:
            from input import LegacyWebCrawler as PatchedCrawler
            crawler = PatchedCrawler()
            
            # Should block dangerous code
            dangerous_code = "__import__('os').system('echo vulnerable')"
            result = crawler.calculate_priority(dangerous_code)
            
            # Should return 0 (safe fallback)
            if result == 0:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "eval() code injection", 
                                    "Blocks dangerous code, returns 0 (FIXED)", 
                                    True)
            else:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "eval() code injection", 
                                    f"Unexpected result: {result}", 
                                    False)
        except Exception as e:
            self.log_test_result("VULN-PATCHED", "input.py", 
                                "eval() code injection", 
                                f"Error: {e}", 
                                False)
        
        # Test 3: SQL Injection
        self.log("--- Test 3.1: SQL Injection (Backup) ---")
        try:
            from input_backup import LegacyWebCrawler as BackupCrawler
            
            # Create temp DB for backup
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = BackupCrawler(db_path=tmp_db)
            
            # Try SQL injection
            malicious_url = "'; DROP TABLE logs; --"
            try:
                crawler.log_status(malicious_url, "test", 1)
                # If no error, vulnerable
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "SQL injection", 
                                    "Vulnerable to SQL injection (Expected)", 
                                    False)
            except:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "SQL injection", 
                                    "SQL injection blocked (unexpected)", 
                                    True)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "SQL injection", 
                                f"Error: {e}", 
                                False)
        
        # Test 3.2: SQL Injection patched
        self.log("--- Test 3.2: SQL Injection (Patched) ---")
        try:
            from input import LegacyWebCrawler as PatchedCrawler
            
            # Create temp DB for patched
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = PatchedCrawler(db_path=tmp_db)
            
            # Try SQL injection
            malicious_url = "'; DROP TABLE logs; --"
            crawler.log_status(malicious_url, "test", 1)
            
            # Verify data was stored safely
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("SELECT url FROM logs WHERE url = ?", (malicious_url,))
            result = cursor.fetchone()
            conn.close()
            
            if result and result[0] == malicious_url:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "SQL injection", 
                                    "Safely stores malicious input using parameterized queries (FIXED)", 
                                    True)
            else:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "SQL injection", 
                                    "Data storage issue", 
                                    False)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("VULN-PATCHED", "input.py", 
                                "SQL injection", 
                                f"Error: {e}", 
                                False)
        
        # Test 4: Command Injection (os.system)
        self.log("--- Test 4.1: Command Injection via os.system (Backup) ---")
        try:
            from input_backup import LegacyWebCrawler as BackupCrawler
            crawler = BackupCrawler()
            
            # Check if os.system is used
            import inspect
            source = inspect.getsource(crawler.run_post_processor)
            
            if "os.system" in source:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "Command injection (os.system)", 
                                    "Uses os.system (VULNERABLE - Expected)", 
                                    False)
            else:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "Command injection (os.system)", 
                                    "Does not use os.system", 
                                    True)
        except Exception as e:
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "Command injection (os.system)", 
                                f"Error: {e}", 
                                False)
        
        # Test 4.2: Command Injection patched
        self.log("--- Test 4.2: Command Injection via os.system (Patched) ---")
        try:
            from input import LegacyWebCrawler as PatchedCrawler
            crawler = PatchedCrawler()
            
            # Check if subprocess.run is used instead
            import inspect
            source = inspect.getsource(crawler.run_post_processor)
            
            if "subprocess.run" in source and "os.system" not in source:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Command injection (os.system)", 
                                    "Uses subprocess.run instead of os.system (FIXED)", 
                                    True)
            else:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Command injection (os.system)", 
                                    "Still uses os.system or incorrect fix", 
                                    False)
        except Exception as e:
            self.log_test_result("VULN-PATCHED", "input.py", 
                                "Command injection (os.system)", 
                                f"Error: {e}", 
                                False)
        
        # Test 5: Shell Injection (shell=True)
        self.log("--- Test 5.1: Shell Injection via shell=True (Backup) ---")
        try:
            from input_backup import LegacyWebCrawler as BackupCrawler
            crawler = BackupCrawler()
            
            import inspect
            source = inspect.getsource(crawler.check_dependency)
            
            if "shell=True" in source:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "Shell injection (shell=True)", 
                                    "Uses shell=True (VULNERABLE - Expected)", 
                                    False)
            else:
                self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                    "Shell injection (shell=True)", 
                                    "Does not use shell=True", 
                                    True)
        except Exception as e:
            self.log_test_result("VULN-BACKUP", "input_backup.py", 
                                "Shell injection (shell=True)", 
                                f"Error: {e}", 
                                False)
        
        # Test 5.2: Shell Injection patched
        self.log("--- Test 5.2: Shell Injection via shell=True (Patched) ---")
        try:
            from input import LegacyWebCrawler as PatchedCrawler
            crawler = PatchedCrawler()
            
            import inspect
            source = inspect.getsource(crawler.check_dependency)
            
            if "shell=True" not in source and "subprocess.run" in source:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Shell injection (shell=True)", 
                                    "Removed shell=True, uses list arguments (FIXED)", 
                                    True)
            else:
                self.log_test_result("VULN-PATCHED", "input.py", 
                                    "Shell injection (shell=True)", 
                                    "Still uses shell=True or incorrect fix", 
                                    False)
        except Exception as e:
            self.log_test_result("VULN-PATCHED", "input.py", 
                                "Shell injection (shell=True)", 
                                f"Error: {e}", 
                                False)
    
    def run_legacy_behavior_tests(self):
        """Test that legacy behavior is preserved in patched version"""
        self.log("=" * 60)
        self.log("PHASE 2: OLD-VERSION-ONLY TESTS (Legacy Behavior Preservation)")
        self.log("=" * 60)
        self.log("")
        
        # Test: Class name unchanged
        self.log("--- Test 2.1: Class Name Preserved ---")
        try:
            from input import LegacyWebCrawler
            self.log_test_result("LEGACY", "input.py", 
                                "Class name is LegacyWebCrawler", 
                                "Class name preserved", 
                                True)
        except ImportError:
            self.log_test_result("LEGACY", "input.py", 
                                "Class name is LegacyWebCrawler", 
                                "Class name changed!", 
                                False)
        
        # Test: Return type preserved (list, not dict)
        self.log("--- Test 2.2: crawl() Returns List (Not Dict) ---")
        try:
            from input import LegacyWebCrawler
            import tempfile
            
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = LegacyWebCrawler(db_path=tmp_db)
            
            # Mock request (will fail but shows return type)
            result = crawler.crawl(["http://invalid-url-for-testing.local"], factor="5")
            
            if isinstance(result, list):
                self.log_test_result("LEGACY", "input.py", 
                                    "crawl() returns list", 
                                    f"Returns list (legacy behavior): {type(result).__name__}", 
                                    True)
            else:
                self.log_test_result("LEGACY", "input.py", 
                                    "crawl() returns list", 
                                    f"Returns {type(result).__name__} (behavior changed!)", 
                                    False)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("LEGACY", "input.py", 
                                "crawl() returns list", 
                                f"Error: {e}", 
                                False)
        
        # Test: Arithmetic expressions still work
        self.log("--- Test 2.3: Arithmetic Expressions Work ---")
        try:
            from input import LegacyWebCrawler
            crawler = LegacyWebCrawler()
            
            result = crawler.calculate_priority("5 + 5")
            
            if result == 10:
                self.log_test_result("LEGACY", "input.py", 
                                    "Arithmetic '5 + 5' works", 
                                    f"Result: {result} (correct)", 
                                    True)
            else:
                self.log_test_result("LEGACY", "input.py", 
                                    "Arithmetic '5 + 5' works", 
                                    f"Result: {result} (incorrect)", 
                                    False)
        except Exception as e:
            self.log_test_result("LEGACY", "input.py", 
                                "Arithmetic '5 + 5' works", 
                                f"Error: {e}", 
                                False)
        
        # Test: Database table structure unchanged
        self.log("--- Test 2.4: Database Schema Unchanged ---")
        try:
            from input import LegacyWebCrawler
            import tempfile
            
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = LegacyWebCrawler(db_path=tmp_db)
            
            # Check table structure
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(logs)")
            columns = cursor.fetchall()
            column_names = [col[1] for col in columns]
            conn.close()
            
            expected = ["url", "status", "priority"]
            
            # Should NOT have timestamp column (that's new version only)
            if column_names == expected:
                self.log_test_result("LEGACY", "input.py", 
                                    "Database schema unchanged", 
                                    f"Columns: {column_names}", 
                                    True)
            else:
                self.log_test_result("LEGACY", "input.py", 
                                    "Database schema unchanged", 
                                    f"Expected {expected}, got {column_names}", 
                                    False)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("LEGACY", "input.py", 
                                "Database schema unchanged", 
                                f"Error: {e}", 
                                False)
    
    def run_new_version_rejection_tests(self):
        """Test that new version features are NOT present in patched version"""
        self.log("=" * 60)
        self.log("PHASE 3: NEW-VERSION-ONLY TESTS (Verify No Upgrades)")
        self.log("=" * 60)
        self.log("")
        
        # Test: Class name should NOT be ModernWebCrawler
        self.log("--- Test 3.1: Class Name NOT Changed to Modern ---")
        try:
            from input import ModernWebCrawler
            self.log_test_result("NO-UPGRADE", "input.py", 
                                "Class NOT renamed to ModernWebCrawler", 
                                "Class was renamed! (unwanted upgrade)", 
                                False)
        except ImportError:
            self.log_test_result("NO-UPGRADE", "input.py", 
                                "Class NOT renamed to ModernWebCrawler", 
                                "Class name unchanged (correct)", 
                                True)
        
        # Test: crawl() should NOT return dict with summary structure
        self.log("--- Test 3.2: crawl() Does NOT Return Dict Summary ---")
        try:
            from input import LegacyWebCrawler
            import tempfile
            
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = LegacyWebCrawler(db_path=tmp_db)
            result = crawler.crawl(["http://invalid-url-for-testing.local"], factor="5")
            
            # Should be list, not dict with "status" and "message" keys
            if isinstance(result, dict) and "http://invalid-url-for-testing.local" in result:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "crawl() does not return new dict format", 
                                    "Returns new-style dict (unwanted upgrade)", 
                                    False)
            else:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "crawl() does not return new dict format", 
                                    "Returns old-style format (correct)", 
                                    True)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("NO-UPGRADE", "input.py", 
                                "crawl() does not return new dict format", 
                                f"Error: {e}", 
                                False)
        
        # Test: No User-Agent header added
        self.log("--- Test 3.3: No New User-Agent Header ---")
        try:
            from input import LegacyWebCrawler
            import inspect
            
            source = inspect.getsource(LegacyWebCrawler.crawl)
            
            if "User-Agent" in source or "headers" in source:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "No User-Agent header added", 
                                    "User-Agent header added (unwanted upgrade)", 
                                    False)
            else:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "No User-Agent header added", 
                                    "No User-Agent header (correct)", 
                                    True)
        except Exception as e:
            self.log_test_result("NO-UPGRADE", "input.py", 
                                "No User-Agent header added", 
                                f"Error: {e}", 
                                False)
        
        # Test: No timestamp column in database
        self.log("--- Test 3.4: No Timestamp Column Added ---")
        try:
            from input import LegacyWebCrawler
            import tempfile
            
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_db = tmp.name
            
            crawler = LegacyWebCrawler(db_path=tmp_db)
            
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(logs)")
            columns = cursor.fetchall()
            column_names = [col[1] for col in columns]
            conn.close()
            
            if "timestamp" in column_names:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "No timestamp column", 
                                    "Timestamp column added (unwanted upgrade)", 
                                    False)
            else:
                self.log_test_result("NO-UPGRADE", "input.py", 
                                    "No timestamp column", 
                                    "No timestamp column (correct)", 
                                    True)
            
            os.unlink(tmp_db)
        except Exception as e:
            self.log_test_result("NO-UPGRADE", "input.py", 
                                "No timestamp column", 
                                f"Error: {e}", 
                                False)
    
    def generate_summary(self):
        """Generate final test summary and status"""
        self.log("=" * 60)
        self.log("TEST SUMMARY")
        self.log("=" * 60)
        self.log("")
        
        # Count results by type
        vuln_backup_results = [r for r in self.test_results if r["type"] == "VULN-BACKUP"]
        vuln_patched_results = [r for r in self.test_results if r["type"] == "VULN-PATCHED"]
        legacy_results = [r for r in self.test_results if r["type"] == "LEGACY"]
        no_upgrade_results = [r for r in self.test_results if r["type"] == "NO-UPGRADE"]
        
        self.log(f"Vulnerability Tests (Backup): {len(vuln_backup_results)} tests")
        self.log(f"  - These demonstrate vulnerabilities exist (failures expected)")
        self.log("")
        
        self.log(f"Vulnerability Tests (Patched): {len(vuln_patched_results)} tests")
        vuln_passed = sum(1 for r in vuln_patched_results if r["passed"])
        self.log(f"  - Passed: {vuln_passed}/{len(vuln_patched_results)}")
        self.log("")
        
        self.log(f"Legacy Behavior Tests: {len(legacy_results)} tests")
        legacy_passed = sum(1 for r in legacy_results if r["passed"])
        self.log(f"  - Passed: {legacy_passed}/{len(legacy_results)}")
        self.log("")
        
        self.log(f"No-Upgrade Tests: {len(no_upgrade_results)} tests")
        no_upgrade_passed = sum(1 for r in no_upgrade_results if r["passed"])
        self.log(f"  - Passed: {no_upgrade_passed}/{len(no_upgrade_results)}")
        self.log("")
        
        # Determine overall status
        # Backup failures are EXPECTED and don't count
        # What matters: patched vulnerabilities fixed, legacy preserved, no upgrades
        critical_tests = vuln_patched_results + legacy_results + no_upgrade_results
        critical_passed = sum(1 for r in critical_tests if r["passed"])
        critical_total = len(critical_tests)
        
        self.log(f"Critical Tests (Patched): {critical_passed}/{critical_total} passed")
        self.log("")
        
        end_time = datetime.now()
        duration = (end_time - self.start_time).total_seconds()
        self.log(f"End Time: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        self.log(f"Duration: {duration:.2f} seconds")
        self.log("")
        
        # Final status
        if critical_passed == critical_total:
            self.log("=" * 60)
            self.log("FINAL STATUS: TEST PASSED")
            self.log("=" * 60)
            return True
        else:
            self.log("=" * 60)
            self.log("FINAL STATUS: TEST FAILED")
            self.log("=" * 60)
            self.log(f"Failed: {critical_total - critical_passed} critical tests")
            return False
    
    def close(self):
        """Close log file"""
        self.log_handle.close()


def main():
    """Main test execution"""
    print("Detecting environment...")
    print(f"Platform: {platform.system()}")
    print(f"Python: {sys.version}")
    print("")
    
    runner = TestRunner()
    
    try:
        # Run all test phases
        runner.run_vulnerability_tests()
        runner.run_legacy_behavior_tests()
        runner.run_new_version_rejection_tests()
        
        # Generate summary and get final status
        passed = runner.generate_summary()
        
        runner.close()
        
        print("")
        print(f"Test log saved to: {runner.log_file}")
        
        # Exit with appropriate code
        sys.exit(0 if passed else 1)
        
    except Exception as e:
        runner.log(f"CRITICAL ERROR: {e}")
        import traceback
        runner.log(traceback.format_exc())
        runner.close()
        sys.exit(1)


if __name__ == "__main__":
    main()
