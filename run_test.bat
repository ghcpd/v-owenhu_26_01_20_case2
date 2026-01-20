@echo off
setlocal enabledelayedexpansion
set ROOT=%~dp0
if defined PYTHON (
  set PYTHON_BIN=%PYTHON%
) else (
  set PYTHON_BIN=python
)
set STATUS=0

echo Using PYTHON_BIN=%PYTHON_BIN%
REM Vulnerability demonstration on backup (expected vulnerabilities)
"%PYTHON_BIN%" "%ROOT%tests\run_tests.py" --module "%ROOT%input_backup.py" --category vuln --expect-vulnerable

REM Patched vulnerability tests (must pass: no vulnerabilities detected)
"%PYTHON_BIN%" "%ROOT%tests\run_tests.py" --module "%ROOT%input.py" --category vuln
if errorlevel 1 set STATUS=1

REM Legacy-only tests (must pass on patched)
"%PYTHON_BIN%" "%ROOT%tests\run_tests.py" --module "%ROOT%input.py" --category legacy
if errorlevel 1 set STATUS=1

REM New-version-only tests (must fail on patched; if they pass, mark failure)
"%PYTHON_BIN%" "%ROOT%tests\run_tests.py" --module "%ROOT%input.py" --category newversion
if not errorlevel 1 set STATUS=1

exit /b %STATUS%
