#!/bin/bash

# Test runner for Linux/macOS

echo "Running tests on Linux/macOS..."

# Activate virtual environment if available
if [ -d "venv" ]; then
    source venv/bin/activate
fi

# Run the automatic test script
python3 auto_test.py

echo "Tests completed. Check logs/test_run.log for details."
