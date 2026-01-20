#!/bin/bash

# Setup script for Linux/macOS

echo "Setting up environment..."

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create necessary directories
mkdir -p logs scripts downloads

echo "Setup complete!"
echo "To activate the environment, run: source venv/bin/activate"
