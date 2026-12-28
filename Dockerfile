FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir cryptography
WORKDIR /app
COPY probe.py /app/probe.py
COPY server.py /app/server.py
EXPOSE 8080
CMD ["python3", "/app/server.py"]
