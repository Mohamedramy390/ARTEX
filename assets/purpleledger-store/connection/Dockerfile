FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS base
WORKDIR /gateway
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001

FROM base AS gateway
COPY gateway.py .
CMD ["python","gateway.py"]

FROM base AS qualification
COPY worker_check.py .
CMD ["python","worker_check.py"]
