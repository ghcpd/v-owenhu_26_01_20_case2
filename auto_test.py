import os
import sys
import platform
import subprocess
from datetime import datetime
from pathlib import Path

def timestamp():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_env():
    system = platform.system().lower()
    if Path("/.dockerenv").exists() or os.environ.get("RUNNING_IN_DOCKER"):
        return "docker"
    if system.startswith("win"):
        return "windows"
    return "posix"


def main():
    root = Path(__file__).parent.resolve()
    logs_dir = root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / "test_run.log"

    env = detect_env()
    if env == "windows":
        cmd = ["cmd", "/c", str(root / "run_test.bat")]
    else:
        cmd = ["bash", str(root / "run_test.sh")]

    with log_file.open("w", encoding="utf-8") as log:
        log.write(f"{timestamp()} START env={env} cmd={' '.join(cmd)}\n")
        log.flush()
        try:
            env_vars = os.environ.copy()
            env_vars["PYTHON"] = sys.executable
            proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env_vars)
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.rstrip('\n')
                stamped = f"{timestamp()} {line}"
                log.write(stamped + "\n")
                log.flush()
            proc.wait()
            exit_code = proc.returncode
        except Exception as exc:
            exit_code = 1
            log.write(f"{timestamp()} ERROR {exc}\n")
        final_status = "TEST PASSED" if exit_code == 0 else "TEST FAILED"
        log.write(f"{timestamp()} {final_status}\n")
        log.flush()
    print(final_status)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
