FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /srv
COPY requirements.txt requirements.lock ./
RUN python -m pip install --no-cache-dir -r requirements.txt -c requirements.lock
RUN --network=none mkdir -p /data && chown 10001:10001 /data
COPY app/ /srv/app/
USER 10001:10001

FROM base AS store
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000","--no-proxy-headers","--no-access-log"]

FROM base AS checks
COPY tests/ /srv/tests/
CMD ["python","-m","unittest","discover","-s","tests","-v"]
