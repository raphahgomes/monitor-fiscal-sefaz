# Stage 1: Builder (compila dependências Python com headers C em venv isolado)
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev libffi-dev gcc \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt


# Stage 2: Runtime enxuto (sem gcc nem headers de compilação)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PATH="/opt/venv/bin:$PATH" \
    REQUESTS_CA_BUNDLE=/app/deploy/certs/cacert_bundle.pem \
    SSL_CERT_FILE=/app/deploy/certs/cacert_bundle.pem

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 \
    libcairo2 libpq5 shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
COPY . .

RUN sed -i 's/\r$//' /app/deploy/entrypoint.sh \
    && chmod +x /app/deploy/entrypoint.sh \
    && mkdir -p /app/staticfiles /app/media /app/logs /app/deploy/certs \
    && python -c "import urllib.request, certifi; from cryptography import x509; from cryptography.hazmat.primitives import serialization; base=open(certifi.where(),'rb').read(); extra=b'\n'.join(x509.load_der_x509_certificate(urllib.request.urlopen(u,timeout=15).read()).public_bytes(serialization.Encoding.PEM) for u in ('http://yr2.i.lencr.org/','http://yr.i.lencr.org/')); open('/app/deploy/certs/cacert_bundle.pem','wb').write(base+b'\n'+extra)" \
    && python manage.py collectstatic --noinput 2>/dev/null || true \
    && groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home appuser \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz/')" || exit 1

ENTRYPOINT ["/app/deploy/entrypoint.sh"]
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3", "--timeout", "120", "--worker-tmp-dir", "/tmp"]
