FROM python:3.11-slim
WORKDIR /app
COPY probe.py /app/probe.py
COPY server.py /app/server.py
EXPOSE 8080
CMD ["python3", "/app/server.py"]
