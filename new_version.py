import os
import sys
import json
import sqlite3
import subprocess
import requests

class ModernWebCrawler:
    def __init__(self, db_path="crawler_cache.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS logs (url TEXT, status TEXT, priority INTEGER, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)")
        conn.commit()
        conn.close()

    def load_settings(self, settings_blob):
        data = json.loads(settings_blob.decode('utf-8'))
        return data

    def calculate_priority(self, factor_str):
        try:
            return int(factor_str)
        except ValueError:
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
        
        safe_filename = os.path.basename(url.replace("/", "_"))
        file_path = os.path.join(target_dir, safe_filename)
        
        with open(file_path, "w") as f:
            f.write(content)
        return file_path

    def run_post_processor(self, script_name, file_path):
        safe_script = os.path.basename(script_name)
        script_full_path = os.path.join("scripts", safe_script)
        subprocess.run(["python3", script_full_path, "--path", file_path], check=True)

    def check_dependency(self, tool_name):
        result = subprocess.run(["which", tool_name], capture_output=True)
        return result.returncode == 0

    def crawl(self, url_list, factor="1"):
        summary = {}
        priority = self.calculate_priority(factor)
        headers = {'User-Agent': 'ModernCrawler/2.0'}
        
        for url in url_list:
            try:
                resp = requests.get(url, headers=headers, timeout=10)
                self.log_status(url, "Success", priority)
                path = self.save_page(url, resp.text)
                summary[url] = {"status": "Success", "local_path": path}
            except Exception as e:
                self.log_status(url, "Failed", priority)
                summary[url] = {"status": "Error", "message": str(e)}
        return summary

if __name__ == "__main__":
    crawler = ModernWebCrawler()
    print(crawler.crawl(["https://example.com"], factor="10"))