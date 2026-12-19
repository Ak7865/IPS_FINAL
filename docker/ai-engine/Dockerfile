FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC

WORKDIR /app

COPY docker/ai-engine/requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --timeout 180 --retries 5 -r /app/requirements.txt

COPY ai/ /app/ai/
COPY config/nodes.json /app/config/nodes.json

EXPOSE 18098

CMD ["python", "-m", "uvicorn", "ai.service:app", "--host", "0.0.0.0", "--port", "18098"]
