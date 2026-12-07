FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IPS_AUTH_DB=/var/lib/ips-auth/auth.sqlite3 \
    IPS_AUTH_NODE_TOKENS=/run/ips-auth-internal \
    IPS_AUTH_BOOTSTRAP_DIR=/run/ips-auth-bootstrap \
    DISCOVERY_URL=http://discovery:8090

WORKDIR /app
COPY auth_registry.py /app/auth_registry.py
COPY entrypoint.sh /app/entrypoint.sh
RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin ipsauth \
    && chmod 0755 /app/entrypoint.sh \
    && mkdir -p /var/lib/ips-auth \
    && chown -R ipsauth:ipsauth /var/lib/ips-auth

EXPOSE 8095
ENTRYPOINT ["/app/entrypoint.sh"]
