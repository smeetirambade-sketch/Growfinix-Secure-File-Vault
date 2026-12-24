
FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY auth/ ./auth/
COPY crypto/ ./crypto/
COPY key_management/ ./key_management/
COPY vault/ ./vault/
COPY main.py .

RUN mkdir -p /app/storage /app/keys \
    && useradd --create-home --shell /usr/sbin/nologin vaultuser \
    && chown -R vaultuser:vaultuser /app

USER vaultuser

CMD ["python", "main.py"]
