#!/bin/bash

echo "=== Running Security Backport Tests (Linux/macOS) ==="
echo ""
python3 auto_test.py 2>&1 | tee logs/manual_test_run.log
