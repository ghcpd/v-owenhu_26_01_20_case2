import os
import sys
import pickle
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
        data = pickle.loads(settings_blob)
        return data

    def calculate_priority(self, factor_str):
        return eval(factor_str)

    def log_status(self, url, status, priority):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        query = "INSERT INTO logs (url, status, priority) VALUES ('%s', '%s', %d)" % (url, status, priority)
        cursor.execute(query)
        conn.commit()
        conn.close()

    def save_page(self, url, content, target_dir="downloads"):
        if not os.path.exists(target_dir):
            os.makedirs(target_dir)
        
        filename = url.replace("http://", "").replace("https://", "").replace("/", "_")
        file_path = os.path.join(target_dir, filename)
        
        with open(file_path, "w") as f:
            f.write(content)
        return file_path

    def run_post_processor(self, script_name, file_path):
        cmd = "python3 scripts/%s --path %s" % (script_name, file_path)
        os.system(cmd)

    def check_dependency(self, tool_name):
        result = subprocess.run("which " + tool_name, shell=True, capture_output=True)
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
