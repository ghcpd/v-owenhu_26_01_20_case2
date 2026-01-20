#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PYTHON_BIN=${PYTHON:-python3}

echo "Using PYTHON_BIN=$PYTHON_BIN"

status=0

# Vulnerability demonstration on backup (expected to show vulnerabilities)
$PYTHON_BIN "$ROOT/tests/run_tests.py" --module "$ROOT/input_backup.py" --category vuln --expect-vulnerable || true

# Patched vulnerability tests (must pass: no vulnerabilities detected)
$PYTHON_BIN "$ROOT/tests/run_tests.py" --module "$ROOT/input.py" --category vuln || status=$?

# Legacy-only tests (must pass on patched)
$PYTHON_BIN "$ROOT/tests/run_tests.py" --module "$ROOT/input.py" --category legacy || status=$?

# New-version-only tests (must fail on patched; runner returns non-zero if any test passes)
$PYTHON_BIN "$ROOT/tests/run_tests.py" --module "$ROOT/input.py" --category newversion && status=1 || true

exit $status
