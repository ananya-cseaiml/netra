FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETRA_DB_PATH=/app/data/netra_fastapi.db \
    NETRA_DATABASE_URL=sqlite:////app/data/netra_fastapi.db

WORKDIR /app

# Create persistent directories for SQLite database, uploads, and Joblib model artifacts
RUN mkdir -p /app/data /app/datasets /app/models

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
