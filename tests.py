import datetime
import importlib.util
import os
import shutil
import sys
import tempfile


def load_module(module_name, path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def log_result(results, category, file_name, test_name, message, status):
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    line = f"{timestamp} [{category}] {file_name} {test_name} {status} {message}"
    print(line)
    results.append({
        "timestamp": timestamp,
        "category": category,
        "file": file_name,
        "test": test_name,
        "message": message,
        "status": status,
    })


def vulnerability_test_backup_eval(base_dir, results):
    tmp_dir = tempfile.mkdtemp()
    marker_path = os.path.join(tmp_dir, "marker.txt")
    db_path = os.path.join(tmp_dir, "cache.db")
    backup_mod = load_module("input_backup_mod", os.path.join(base_dir, "input_backup.py"))
    crawler = backup_mod.LegacyWebCrawler(db_path=db_path)
    payload = "__import__('builtins').open(%r, 'w').write('x')" % marker_path
    try:
        crawler.calculate_priority(payload)
    except Exception as exc:  # noqa: BLE001
        log_result(results, "vulnerability", "input_backup.py", "calculate_priority_eval", f"exception {exc}", "FAIL_EXPECTED")
    finally:
        vulnerable = os.path.exists(marker_path)
        status = "FAIL_EXPECTED" if vulnerable else "UNEXPECTED_PASS"
        message = "marker created via eval" if vulnerable else "no marker created"
        log_result(results, "vulnerability", "input_backup.py", "calculate_priority_eval", message, status)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return vulnerable


def vulnerability_test_patched_eval(base_dir, results):
    tmp_dir = tempfile.mkdtemp()
    marker_path = os.path.join(tmp_dir, "marker.txt")
    db_path = os.path.join(tmp_dir, "cache.db")
    mod = load_module("input_mod", os.path.join(base_dir, "input.py"))
    crawler = mod.LegacyWebCrawler(db_path=db_path)
    payload = "__import__('builtins').open(%r, 'w').write('x')" % marker_path
    try:
        crawler.calculate_priority(payload)
    except Exception as exc:  # noqa: BLE001
        log_result(results, "vulnerability", "input.py", "calculate_priority_eval", f"exception {exc}", "FAIL")
    finally:
        secure = not os.path.exists(marker_path)
        status = "PASS" if secure else "FAIL"
        message = "marker blocked" if secure else "marker created (should not happen)"
        log_result(results, "vulnerability", "input.py", "calculate_priority_eval", message, status)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return secure


def stub_get(url, timeout=5):  # noqa: ARG001
    class Resp:
        def __init__(self, text):
            self.text = text
    return Resp(f"content for {url}")


def old_version_behavior_test(base_dir, results):
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "cache.db")
    download_dir = os.path.join(tmp_dir, "downloads")
    mod = load_module("input_mod_behavior", os.path.join(base_dir, "input.py"))
    mod.requests.get = stub_get
    crawler = mod.LegacyWebCrawler(db_path=db_path)
    original_save = crawler.save_page

    def patched_save(url, content, target_dir=download_dir):
        return original_save(url, content, target_dir)

    crawler.save_page = patched_save
    urls = ["http://example.com/a", "http://example.com/b"]
    output = crawler.crawl(urls, factor="3")
    success = isinstance(output, list) and len(output) == len(urls)
    files_exist = all(os.path.exists(path) for path in output)
    status = "PASS" if success and files_exist else "FAIL"
    message = f"type={type(output).__name__}, files_exist={files_exist}"
    log_result(results, "old-version", "input.py", "crawl_returns_list", message, status)
    shutil.rmtree(tmp_dir, ignore_errors=True)
    return status == "PASS"


def new_version_only_behavior_test(base_dir, results):
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "cache.db")
    mod = load_module("input_mod_newonly", os.path.join(base_dir, "input.py"))
    mod.requests.get = stub_get
    crawler = mod.LegacyWebCrawler(db_path=db_path)
    urls = ["http://example.com/a"]
    output = crawler.crawl(urls, factor="4")
    is_modern_shape = isinstance(output, dict)
    status = "FAIL_EXPECTED" if not is_modern_shape else "UNEXPECTED_PASS"
    message = "dict summary not present (legacy preserved)" if not is_modern_shape else "dict summary detected"
    log_result(results, "new-version-only", "input.py", "crawl_not_upgraded", message, status)
    shutil.rmtree(tmp_dir, ignore_errors=True)
    return not is_modern_shape


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    results = []

    backup_failed = vulnerability_test_backup_eval(base_dir, results)
    patched_secure = vulnerability_test_patched_eval(base_dir, results)
    legacy_ok = old_version_behavior_test(base_dir, results)
    not_upgraded = new_version_only_behavior_test(base_dir, results)

    overall_pass = backup_failed and patched_secure and legacy_ok and not_upgraded
    summary_status = "TESTS PASSED" if overall_pass else "TESTS FAILED"
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    print(f"{timestamp} [summary] all tests {summary_status}")
    sys.exit(0 if overall_pass else 1)


if __name__ == "__main__":
    main()
