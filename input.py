import os
import sys
import pickle
import json
import sqlite3
import subprocess
import requests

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
        data = json.loads(settings_blob.decode('utf-8') if isinstance(settings_blob, bytes) else settings_blob)
        return data

    def calculate_priority(self, factor_str):
        try:
            return int(factor_str)
        except (ValueError, TypeError):
            return 0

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
        
        filename = url.replace("http://", "").replace("https://", "").replace("/", "_")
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
        safe_tool = os.path.basename(tool_name)
        result = subprocess.run(["which", safe_tool], capture_output=True)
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