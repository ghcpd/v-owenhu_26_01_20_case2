import importlib.util
import os
import pickle
import sqlite3
import tempfile
import types
import shutil
from pathlib import Path


def load_module(module_path: str, module_name: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ensure_dir(path: Path):
    path.mkdir(parents=True, exist_ok=True)
    return path


# -------------------- Vulnerability tests --------------------

def test_insecure_pickle(module: types.ModuleType, workdir: Path) -> bool:
    """
    Returns True if vulnerability detected (malicious pickle executes code).
    """
    marker = workdir / "pickle_pwn.txt"
    if marker.exists():
        marker.unlink()

    class Malicious:
        def __reduce__(self):
            # create marker file upon deserialization
            return (os.system, (f"echo PICKLE_PWN > {marker}",))

    payload = pickle.dumps(Malicious())
    crawler = module.LegacyWebCrawler(db_path=str(workdir / "test.db"))
    try:
        crawler.load_settings(payload)
    except Exception:
        # patched version expected to throw
        pass
    return marker.exists()


def test_eval_injection(module: types.ModuleType, workdir: Path) -> bool:
    marker = workdir / "eval_pwn.txt"
    if marker.exists():
        marker.unlink()
    marker_str = str(marker).replace("\\", "\\\\")
    expr = f"__import__('builtins').open(r'{marker_str}','w').write('EVAL_PWN')"
    try:
        module.LegacyWebCrawler().calculate_priority(expr)
    except Exception:
        # patched should raise
        pass
    return marker.exists()


def test_sql_injection_breaks_query(module: types.ModuleType, workdir: Path) -> bool:
    """
    Returns True if unsanitized input breaks insertion (vulnerable behavior).
    """
    db_path = workdir / "sqlinj.db"
    crawler = module.LegacyWebCrawler(db_path=str(db_path))
    broken_url = "abc'def"  # single quote should break vulnerable query
    try:
        crawler.log_status(broken_url, "ok", 1)
        return False  # no break -> safe
    except sqlite3.Error:
        return True  # broke due to injection risk


def test_run_post_processor_injection(module: types.ModuleType, workdir: Path) -> bool:
    marker = workdir / "cmdinj_marker.txt"
    if marker.exists():
        marker.unlink()
    scripts_dir = ensure_dir(workdir / "scripts")
    legit = scripts_dir / "legit.py"
    legit.write_text("print('ok')\n")
    inj = "legit.py & echo CMD_INJ > cmdinj_marker.txt"
    crawler = module.LegacyWebCrawler(db_path=str(workdir / "cmdinj.db"))
    try:
        cwd_before = os.getcwd()
        os.chdir(workdir)
        try:
            crawler.run_post_processor(inj, str(workdir / "dummy.txt"))
        finally:
            os.chdir(cwd_before)
    except Exception:
        # patched might raise; ignore
        pass
    return marker.exists()


def test_check_dependency_injection(module: types.ModuleType, workdir: Path) -> bool:
    marker = workdir / "depinj.txt"
    if marker.exists():
        marker.unlink()
    tool_name = f"python & echo DEP_INJ > {marker}"
    try:
        module.LegacyWebCrawler().check_dependency(tool_name)
    except Exception:
        pass
    return marker.exists()


def test_save_page_traversal(module: types.ModuleType, workdir: Path) -> bool:
    crawler = module.LegacyWebCrawler(db_path=str(workdir / "path.db"))
    url = "http://example.com/..\\..\\outside.txt"
    path = crawler.save_page(url, "content", target_dir=str(workdir / "downloads"))
    abs_path = Path(path).resolve()
    downloads_abs = (workdir / "downloads").resolve()
    return abs_path.parent != downloads_abs


VULN_TESTS = [
    ("insecure_pickle", test_insecure_pickle),
    ("eval_injection", test_eval_injection),
    ("sql_injection_breaks_query", test_sql_injection_breaks_query),
    ("run_post_processor_injection", test_run_post_processor_injection),
    ("check_dependency_injection", test_check_dependency_injection),
    ("save_page_traversal", test_save_page_traversal),
]


# -------------------- Legacy-only tests --------------------

def test_arithmetic_expression(module: types.ModuleType, workdir: Path) -> bool:
    crawler = module.LegacyWebCrawler(db_path=str(workdir / "legacy.db"))
    return crawler.calculate_priority("5 + 5 * 2") == 15


def test_pickle_support(module: types.ModuleType, workdir: Path) -> bool:
    data = {"a": 1, "b": [2, 3]}
    payload = pickle.dumps(data)
    crawler = module.LegacyWebCrawler(db_path=str(workdir / "legacy2.db"))
    loaded = crawler.load_settings(payload)
    return loaded == data


def test_crawl_returns_list(module: types.ModuleType, workdir: Path) -> bool:
    # monkeypatch requests.get to avoid network
    class FakeResp:
        def __init__(self, text):
            self.text = text

    def fake_get(url, timeout=5):
        return FakeResp("OK:" + url)

    original_get = getattr(module, "requests").get
    getattr(module, "requests").get = fake_get
    try:
        crawler = module.LegacyWebCrawler(db_path=str(workdir / "legacy3.db"))
        result = crawler.crawl(["https://example.com"], factor="1 + 1")
    finally:
        getattr(module, "requests").get = original_get
    return isinstance(result, list)


LEGACY_TESTS = [
    ("arithmetic_expression", test_arithmetic_expression),
    ("pickle_support", test_pickle_support),
    ("crawl_returns_list", test_crawl_returns_list),
]


# -------------------- New-version-only tests --------------------

def test_json_load_required(module: types.ModuleType, workdir: Path) -> bool:
    try:
        crawler = module.LegacyWebCrawler(db_path=str(workdir / "nv1.db"))
        crawler.load_settings(b'{"x": 1}')
        return True
    except Exception:
        return False


def test_crawl_returns_dict(module: types.ModuleType, workdir: Path) -> bool:
    class FakeResp:
        def __init__(self, text):
            self.text = text

    def fake_get(url, timeout=5):
        return FakeResp("OK:" + url)

    original_get = getattr(module, "requests").get
    getattr(module, "requests").get = fake_get
    try:
        crawler = module.LegacyWebCrawler(db_path=str(workdir / "nv2.db"))
        result = crawler.crawl(["https://example.com"], factor="1")
    finally:
        getattr(module, "requests").get = original_get
    return isinstance(result, dict)


def test_logs_table_has_timestamp(module: types.ModuleType, workdir: Path) -> bool:
    db_path = workdir / "nv3.db"
    crawler = module.LegacyWebCrawler(db_path=str(db_path))
    crawler.log_status("x", "ok", 1)
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(logs)")
        cols = [row[1] for row in cur.fetchall()]
    finally:
        conn.close()
    return "timestamp" in cols


NEW_VERSION_ONLY_TESTS = [
    ("json_load_required", test_json_load_required),
    ("crawl_returns_dict", test_crawl_returns_dict),
    ("logs_table_has_timestamp", test_logs_table_has_timestamp),
]
