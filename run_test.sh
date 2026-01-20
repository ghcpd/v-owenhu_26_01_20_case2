#!/bin/bash

# Test execution script for Linux/macOS
echo "=========================================="
echo "Running Security Backport Tests"
echo "=========================================="
echo ""

# Run the automated test
python3 auto_test.py

# Check exit code
if [ $? -eq 0 ]; then
    echo ""
    echo "=========================================="
    echo "All tests completed. Check logs/test_run.log for details."
    echo "=========================================="
else
    echo ""
    echo "=========================================="
    echo "Tests failed. Check logs/test_run.log for details."
    echo "=========================================="
    exit 1
fi
