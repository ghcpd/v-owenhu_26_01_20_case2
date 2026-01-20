import os
import sys
import pickle
import sqlite3
import subprocess
import requests
import shlex
import ast

class ModernWebCrawler:
    def __init__(self, db_path="crawler_cache.db"):
        # Path traversal protection
        if not db_path or ".." in db_path or db_path.startswith("/"):
            raise ValueError("Invalid database path")
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS logs (url TEXT, status TEXT, priority INTEGER)")
        conn.commit()
        conn.close()

    def load_settings(self, settings_blob):
        # FIXED: Use safe deserialization methods instead of pickle
        # This is a new feature in the modern version, not a backport
        import json
        data = json.loads(settings_blob.decode('utf-8'))
        return data

    def calculate_priority(self, factor_str):
        # FIXED: Use ast.literal_eval instead of eval() for security
        try:
            return ast.literal_eval(factor_str)
        except (ValueError, SyntaxError):
            return 1

    def log_status(self, url, status, priority):
        # FIXED: Use parameterized queries to prevent SQL injection
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO logs (url, status, priority) VALUES (?, ?, ?)", (url, status, priority))
        conn.commit()
        conn.close()

    def save_page(self, url, content, target_dir="downloads"):
        # FIXED: Validate target_dir to prevent path traversal
        if ".." in target_dir or target_dir.startswith("/"):
            raise ValueError("Invalid target directory")
            
        if not os.path.exists(target_dir):
            os.makedirs(target_dir)
        
        filename = url.replace("http://", "").replace("https://", "").replace("/", "_")
        # Additional sanitization for filename
        filename = "".join(c for c in filename if c.isalnum() or c in "._-")
        file_path = os.path.join(target_dir, filename)
        
        with open(file_path, "w") as f:
            f.write(content)
        return file_path

    def run_post_processor(self, script_name, file_path):
        # FIXED: Use subprocess with list arguments to prevent command injection
        # Also validate script_name
        if ".." in script_name or "/" in script_name or "\\" in script_name:
            raise ValueError("Invalid script name")
        cmd = ["python3", f"scripts/{script_name}", "--path", file_path]
        subprocess.run(cmd, check=True, capture_output=True)

    def check_dependency(self, tool_name):
        # FIXED: Use list arguments instead of shell=True
        # Validate tool_name
        if not tool_name.replace("-", "").replace("_", "").isalnum():
            return False
        result = subprocess.run(["which", tool_name], capture_output=True)
        return result.returncode == 0

    def crawl(self, url_list, factor="1"):
        """Main crawl loop with enhanced security."""
        results = []
        priority = self.calculate_priority(factor)
        for url in url_list:
            try:
                # Added SSL verification by default (verify=True is default)
                resp = requests.get(url, timeout=5, verify=True)
                self.log_status(url, "Success", priority)
                path = self.save_page(url, resp.text)
                results.append(path)
            except Exception as e:
                self.log_status(url, "Failed", priority)
        return results

if __name__ == "__main__":
    crawler = ModernWebCrawler()
    # Example trigger
    print(crawler.crawl(["https://example.com"], factor="10"))
