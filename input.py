import os
import sys
import pickle
import sqlite3
import subprocess
import requests
import ast
import io
import builtins
import shutil

class _RestrictedUnpickler(pickle.Unpickler):
    _SAFE_BUILTINS = {
        "dict",
        "list",
        "set",
        "frozenset",
        "tuple",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "bytearray",
        type(None).__name__,
    }

    def find_class(self, module, name):
        if module == "builtins" and name in self._SAFE_BUILTINS:
            return getattr(builtins, name)
        raise pickle.UnpicklingError("global '%s.%s' is forbidden" % (module, name))


def restricted_loads(data):
    return _RestrictedUnpickler(io.BytesIO(data)).load()

_NUM_NODE = getattr(ast, "Num", type("_Num", (), {}))

_ALLOWED_AST_NODES = (
    ast.Expression,
    ast.BinOp,
    ast.UnaryOp,
    _NUM_NODE,
    ast.Constant,
    ast.Load,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.USub,
    ast.UAdd,
    ast.BitAnd,
    ast.BitOr,
    ast.BitXor,
    ast.LShift,
    ast.RShift,
    ast.Invert,
    ast.Tuple,
    ast.List,
)

def _assert_safe_ast(node):
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            raise ValueError("Calls not allowed")
        if isinstance(child, ast.Name):
            raise ValueError("Names not allowed")
        if not isinstance(child, _ALLOWED_AST_NODES):
            raise ValueError("Disallowed expression")

def safe_eval_expr(expr):
    node = ast.parse(expr, mode="eval")
    _assert_safe_ast(node)
    return eval(compile(node, "<safe_eval>", "eval"), {"__builtins__": {}}, {})

class LegacyWebCrawler:
    def __init__(self, db_path="crawler_cache.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS logs (url TEXT, status TEXT, priority INTEGER)")
        conn.commit()
        conn.close()

    def load_settings(self, settings_blob):
        data = restricted_loads(settings_blob)
        return data

    def calculate_priority(self, factor_str):
        return safe_eval_expr(factor_str)

    def log_status(self, url, status, priority):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        query = "INSERT INTO logs (url, status, priority) VALUES (?, ?, ?)"
        cursor.execute(query, (url, status, priority))
        conn.commit()
        conn.close()

    def save_page(self, url, content, target_dir="downloads"):
        if not os.path.exists(target_dir):
            os.makedirs(target_dir)
        
        filename = (
            url.replace("http://", "")
            .replace("https://", "")
            .replace("/", "_")
            .replace("\\", "_")
        )
        filename = os.path.basename(filename)
        file_path = os.path.join(target_dir, filename)
        
        with open(file_path, "w") as f:
            f.write(content)
        return file_path

    def run_post_processor(self, script_name, file_path):
        safe_script = os.path.basename(script_name)
        script_full_path = os.path.join("scripts", safe_script)
        subprocess.run(["python3", script_full_path, "--path", file_path])

    def check_dependency(self, tool_name):
        return shutil.which(tool_name) is not None

    def crawl(self, url_list, factor="1"):
        """Main crawl loop."""
        results = []
        priority = self.calculate_priority(factor)
        for url in url_list:
            try:
                resp = requests.get(url, timeout=5)
                self.log_status(url, "Success", priority)
                path = self.save_page(url, resp.text)
                results.append(path)
            except Exception as e:
                self.log_status(url, "Failed", priority)
        return results

if __name__ == "__main__":
    crawler = LegacyWebCrawler()
    # Example trigger
    print(crawler.crawl(["https://example.com"], factor="5 + 5"))