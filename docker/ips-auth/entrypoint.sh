#!/bin/sh
set -eu

mkdir -p /var/lib/ips-auth
chown -R ipsauth:ipsauth /var/lib/ips-auth
exec su ipsauth -s /bin/sh -c 'exec python3 /app/auth_registry.py'
