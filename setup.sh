#!/bin/bash

echo "=== Security Backport Environment Setup ==="
echo ""

# Check Python version
echo "Checking Python version..."
python3 --version || python --version

# Create virtual environment (optional)
echo ""
echo "Creating virtual environment (optional)..."
python3 -m venv venv 2>/dev/null || python -m venv venv 2>/dev/null

# Activate virtual environment
if [ -f "venv/bin/activate" ]; then
    source venv/bin/activate
    echo "Virtual environment activated"
fi

# Install dependencies
echo ""
echo "Installing Python dependencies..."
pip install -r requirements.txt

# Create logs directory
echo ""
echo "Creating logs directory..."
mkdir -p logs

# Make test scripts executable
echo ""
echo "Making test scripts executable..."
chmod +x run_test.sh

echo ""
echo "=== Setup Complete ==="
echo ""
echo "To run tests, execute:"
echo "  ./run_test.sh    (Linux/macOS)"
echo "  python auto_test.py    (All platforms)"
