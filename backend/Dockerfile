FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    SECURIPULSE_DATA_DIR=/data
WORKDIR /app

COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements-dev.txt

COPY securipulse ./securipulse
COPY tests ./tests
COPY benchmarks ./benchmarks
COPY pytest.ini pyproject.toml ./

RUN useradd --create-home --uid 10001 scanner && mkdir -p /data && chown scanner /data
USER scanner
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health').status==200 else 1)"

CMD ["python", "-m", "securipulse", "serve", "--host", "0.0.0.0", "--port", "8000"]
