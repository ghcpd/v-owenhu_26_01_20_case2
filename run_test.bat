@echo off
REM Test execution script for Windows

echo ==========================================
echo Running Security Backport Tests
echo ==========================================
echo.

REM Run the automated test
python auto_test.py

REM Check exit code
if %ERRORLEVEL% EQU 0 (
    echo.
    echo ==========================================
    echo All tests completed. Check logs\test_run.log for details.
    echo ==========================================
) else (
    echo.
    echo ==========================================
    echo Tests failed. Check logs\test_run.log for details.
    echo ==========================================
    exit /b 1
)
