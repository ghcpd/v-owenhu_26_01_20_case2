import os
import sys
import pickle
import sqlite3
import subprocess
import requests
import ast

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
        data = pickle.loads(settings_blob)
        return data

    def calculate_priority(self, factor_str):
        try:
            # Use ast.literal_eval for literals, compile+eval for safe arithmetic
            # First try literal_eval for simple values
            try:
                return ast.literal_eval(factor_str)
            except:
                # For arithmetic, parse AST and validate it contains only safe operations
                parsed = ast.parse(factor_str, mode='eval')
                # Define safe node types (including both old and new AST node names)
                safe_nodes = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant,
                             ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, 
                             ast.Mod, ast.Pow, ast.USub, ast.UAdd)
                # Add ast.Num if it exists (older Python versions)
                if hasattr(ast, 'Num'):
                    safe_nodes = safe_nodes + (ast.Num,)
                
                # Check that the expression only contains safe node types
                for node in ast.walk(parsed):
                    if not isinstance(node, safe_nodes):
                        raise ValueError("Unsafe operation")
                # If validation passes, evaluate it
                result = eval(compile(parsed, '<string>', 'eval'), {"__builtins__": {}}, {})
                return int(result) if isinstance(result, (int, float)) else 1
        except:
            return 1

    def log_status(self, url, status, priority):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO logs (url, status, priority) VALUES (?, ?, ?)", (url, status, priority))
        conn.commit()
        conn.close()

    def save_page(self, url, content, target_dir="downloads"):
        if not os.path.exists(target_dir):
            os.makedirs(target_dir)
        
        filename = url.replace("http://", "").replace("https://", "").replace("/", "_")
        # Remove characters that are invalid on Windows but keep underscores
        filename = "".join(c if c not in '<>:"|?*' else "_" for c in filename)
        file_path = os.path.join(target_dir, filename)
        
        with open(file_path, "w") as f:
            f.write(content)
        return file_path

    def run_post_processor(self, script_name, file_path):
        cmd = ["python3", "scripts/" + script_name, "--path", file_path]
        subprocess.run(cmd, shell=False)

    def check_dependency(self, tool_name):
        result = subprocess.run(["which", tool_name], shell=False, capture_output=True)
        return result.returncode == 0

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