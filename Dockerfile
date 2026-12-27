FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY fixtures/ ./fixtures/

RUN pip install --no-cache-dir . && \
    useradd --create-home --shell /usr/sbin/nologin appuser

USER appuser

ENTRYPOINT ["zero-leak-netaudit"]
CMD ["demo", "--fixtures-dir", "/app/fixtures"]
