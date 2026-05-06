FROM python:3.9-slim

# Install PostgreSQL client
RUN apt-get update && apt-get install -y \
    postgresql-client curl \
    && rm -rf /var/lib/apt/lists/*

RUN apt update && apt install -y gcc make git cmake build-essential libcapstone-dev

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

RUN pip install \
    --index-url https://pypi.org/simple \
    --extra-index-url http://45.8.251.127:8081/repository/immunity-python-agent/simple/ \
    --trusted-host 45.8.251.127 \
    immunity_python_agent==2.0.6a0

# Create necessary directories
RUN mkdir -p static/uploads templates

COPY vda .

# Ensure uploads directory exists and has proper permissions
RUN chmod 777 static/uploads

EXPOSE 5000

CMD ["python3", "manage.py", "runserver", "0.0.0.0:8000"]