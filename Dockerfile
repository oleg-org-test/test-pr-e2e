# Vulnerable Dockerfile for python-user-service
# Attack Chain: Container misconfigurations enable jsonpickle deserialization RCE
FROM python:2.7-slim

# VULNERABILITY: Running as root (no USER directive)
# KICS: RUN Using 'latest' tag, RUN Using 'latest' tag, RUN Not Using User

# VULNERABILITY: Hardcoded secrets in environment
ENV SECRET_KEY="hardcoded-secret-key-do-not-change"
ENV DATABASE_PASSWORD="SuperSecretPassword123"
ENV API_TOKEN="sk-1234567890abcdef"

# VULNERABILITY: Installing packages without version pinning
# SCA correlation: Could pull vulnerable versions
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    ssh \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# VULNERABILITY: Copying entire directory without .dockerignore considerations
COPY . /app

# VULNERABILITY: Installing dependencies without hash verification
# SCA correlation: Flask 1.0.2, Jinja2 2.10, jsonpickle 0.9.6 are all vulnerable
RUN pip install --no-cache-dir -r requirements.txt

# VULNERABILITY: Exposing unnecessary ports
EXPOSE 5000 22 8080 9000

# VULNERABILITY: Using shell form instead of exec form
# KICS: HEALTHCHECK instruction not set
CMD python app.py

# VULNERABILITY: No healthcheck defined
# KICS: HEALTHCHECK instruction not set

# VULNERABILITY: Writable /tmp directory for exploits
RUN chmod 777 /tmp
