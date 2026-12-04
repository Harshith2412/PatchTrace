FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update \
    && apt-get install --no-install-recommends -y openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY patchtrace ./patchtrace
COPY cases ./cases
COPY lab/baseline.json lab/candidate.json lab/candidate.sha256 ./lab/
USER 65532:65532
HEALTHCHECK --interval=5s --timeout=2s --start-period=2s \
    CMD ["python", "-m", "patchtrace", "assess", "CVE-2024-2004", "8.7.0"]
CMD ["sleep", "infinity"]
