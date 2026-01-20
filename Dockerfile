FROM python:3.9-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY input.py .
COPY input_backup.py .
COPY new_version.py .
COPY auto_test.py .
COPY run_test.sh .

# Make test script executable
RUN chmod +x run_test.sh

# Create logs directory
RUN mkdir -p logs

CMD ["python", "auto_test.py"]
