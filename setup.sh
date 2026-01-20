#!/bin/bash

# Setup script for Linux/macOS
echo "Setting up Python environment for security backport testing..."

# Check Python version
python3 --version || { echo "Python 3 is required"; exit 1; }

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# Create necessary directories
echo "Creating directories..."
mkdir -p logs downloads scripts

# Make test scripts executable
chmod +x run_test.sh

echo ""
echo "Setup complete!"
echo "To activate the environment, run: source venv/bin/activate"
echo "To run tests, execute: python auto_test.py"
echo "Or run: ./run_test.sh"
