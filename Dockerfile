FROM python:3.11.7-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml requirements.txt ./
RUN pip install --upgrade pip && pip install --no-cache-dir -r requirements.txt

COPY config ./config
COPY examples ./examples
COPY src ./src
COPY scripts ./scripts

RUN pip install --no-deps . && \
    useradd --create-home --shell /bin/bash appuser && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8020

CMD ["uvicorn", "kubeguard.api.main:app", "--host", "0.0.0.0", "--port", "8020"]
