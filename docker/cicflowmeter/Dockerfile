FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8 tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/cicflowmeter
COPY cicflowmeter-python/pyproject.toml ./pyproject.toml
COPY cicflowmeter-python/README.md ./README.md
COPY cicflowmeter-python/LICENSE ./LICENSE
COPY cicflowmeter-python/src/ ./src/

RUN python -m pip install --no-cache-dir .

COPY integration/requirements-runtime.txt /app/integration/requirements-runtime.txt
COPY integration/flow_scoring_service.py /app/integration/flow_scoring_service.py
COPY integration/windows_ml_service/server.py /app/integration/windows_ml_service/server.py
COPY integration/windows_ml_service/feature_adapter.py /app/integration/windows_ml_service/feature_adapter.py
COPY ml/models/ /app/ml/models/

RUN python -m pip install --no-cache-dir --timeout 180 --retries 10 -r /app/integration/requirements-runtime.txt

CMD ["sh", "-c", "python /app/integration/flow_scoring_service.py & exec cicflowmeter -i eth0 -u http://127.0.0.1:8091/api/v1/captured-flows"]
