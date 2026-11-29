FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /service
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY ops ./ops
COPY scripts ./scripts
COPY migrations ./migrations
COPY reconcilex_config.py VERSION ./
COPY alembic.ini .
RUN useradd -u 10001 -r -m serviceuser
USER serviceuser
EXPOSE 8000
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
