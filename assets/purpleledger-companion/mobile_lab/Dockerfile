FROM python:3.12-slim-bookworm
WORKDIR /app
COPY service.py /app/service.py
COPY mobile_lab/server.py /app/mobile_lab/server.py
USER 10001:10001
EXPOSE 8002
CMD ["python3", "/app/mobile_lab/server.py"]
