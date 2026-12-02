# DLP console + API image. Same image runs on any cloud (EKS, AKS, GKE, ACK, OKE, DOKS, OpenShift, ...).
#   docker build -t <registry>/dlp:<version> .
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

# INSTALL_DEPS=0 only for the offline test base (scripts/build_local_base_image.sh), which already has them.
ARG INSTALL_DEPS=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DLP_ENV=production \
    DLP_HOST=0.0.0.0 \
    DLP_PORT=8080 \
    DLP_LOG_FORMAT=json \
    DLP_DATA_DIR=/tmp/dlp

WORKDIR /app
COPY requirements-prod.txt .
RUN if [ "$INSTALL_DEPS" = "1" ]; then pip install --no-cache-dir --disable-pip-version-check -r requirements-prod.txt; fi
# PDF text and OCR for attachments / agent-sent files (dlp/extract.py runs them as sandboxed child processes).
# Without them the server still works and reports such files as "not inspectable".
RUN if [ "$INSTALL_DEPS" = "1" ]; then apt-get update && apt-get install -y --no-install-recommends \
      tesseract-ocr tesseract-ocr-eng poppler-utils && rm -rf /var/lib/apt/lists/*; fi

COPY --chmod=0555 docker/entrypoint.sh /usr/local/bin/dlp-entrypoint
COPY dlp ./dlp
COPY run.py ./
# Sample policy + synthetic EDM hashes. In production mount your own over /app/policies and /app/fixtures/edm.
COPY policies ./policies
COPY fixtures ./fixtures

# Non-root, numeric UID so Kubernetes `runAsNonRoot` can verify it; works on read-only root filesystems
# (only /tmp must be writable - mount an emptyDir there).
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('DLP_PORT','8080')+'/healthz',timeout=2)"]
ENTRYPOINT ["dlp-entrypoint"]
CMD ["serve"]
