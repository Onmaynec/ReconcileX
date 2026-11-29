FROM python:3.12.16-alpine3.24
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /service
RUN apk upgrade --no-cache
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY ops ./ops
COPY scripts ./scripts
COPY migrations ./migrations
COPY reconcilex_config.py VERSION ./
COPY alembic.ini .
RUN addgroup -S -g 10001 serviceuser && adduser -S -D -u 10001 -G serviceuser serviceuser
USER serviceuser
EXPOSE 8000
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
