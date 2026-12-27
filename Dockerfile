FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir ".[platform]"

ENV LOGSPECTER_DB_PATH=/data/platform.db
VOLUME ["/data"]

EXPOSE 8000

CMD ["logspecter", "serve", "--host", "0.0.0.0", "--port", "8000"]
