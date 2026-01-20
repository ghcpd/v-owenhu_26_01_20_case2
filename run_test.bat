@echo off
REM Test runner for Windows

echo Running tests on Windows...

REM Create logs directory if it doesn't exist
if not exist "logs" mkdir logs

REM Run the automatic test script
python auto_test.py

echo Tests completed. Check logs\test_run.log for details.
