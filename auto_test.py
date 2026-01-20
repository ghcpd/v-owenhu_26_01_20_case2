import datetime
import os
import platform
import subprocess


def timestamp():
    return datetime.datetime.utcnow().isoformat() + "Z"


def append_log(log_path, lines):
    with open(log_path, "a", encoding="utf-8") as log_file:
        for line in lines:
            log_file.write(line + "\n")


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    logs_dir = os.path.join(base_dir, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    log_path = os.path.join(logs_dir, "test_run.log")

    system_name = platform.system()
    is_windows = system_name.lower().startswith("windows")
    cmd = ["cmd", "/c", "run_test.bat"] if is_windows else ["bash", "run_test.sh"]

    header = f"{timestamp()} [auto_test] starting tests on {system_name} using {'run_test.bat' if is_windows else 'run_test.sh'}"
    append_log(log_path, [header])

    result = subprocess.run(cmd, capture_output=True, text=True)

    stdout_lines = result.stdout.splitlines() if result.stdout else []
    stderr_lines = result.stderr.splitlines() if result.stderr else []

    append_log(log_path, [f"{timestamp()} [auto_test] stdout begin"] + stdout_lines + [f"{timestamp()} [auto_test] stdout end"])
    if stderr_lines:
        append_log(log_path, [f"{timestamp()} [auto_test] stderr begin"] + stderr_lines + [f"{timestamp()} [auto_test] stderr end"])

    final_status = "TEST PASSED" if result.returncode == 0 else "TEST FAILED"
    footer = f"{timestamp()} [auto_test] {final_status}"
    append_log(log_path, [footer])
    print(final_status)


if __name__ == "__main__":
    main()
