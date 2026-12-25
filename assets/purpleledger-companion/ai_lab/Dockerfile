FROM python:3.12-slim-bookworm
WORKDIR /app
COPY assistant.py /app/assistant.py
COPY ai_lab/server.py /app/ai_lab/server.py
USER 10001:10001
EXPOSE 8001
CMD ["python3", "/app/ai_lab/server.py"]
