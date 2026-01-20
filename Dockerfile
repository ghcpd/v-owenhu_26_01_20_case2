FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY input.py .
COPY input_backup.py .
COPY new_version.py .
COPY auto_test.py .
COPY run_test.sh .
RUN chmod +x run_test.sh

# Create directories
RUN mkdir -p logs downloads scripts

# Run tests on container start
CMD ["python", "auto_test.py"]
