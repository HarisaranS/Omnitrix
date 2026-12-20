#!/usr/bin/env python3
"""Create the private configuration for a loopback-only Omnitrix deployment."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / ".omnitrix-local"


def password_hash(password):
    result = subprocess.run(
        ["htpasswd", "-niBC", "10", "local"],
        input=password + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    # htpasswd uses the bcrypt $2y$ prefix. Caddy's bcrypt implementation accepts it.
    return result.stdout.strip().split(":", 1)[1]


def write(name, value):
    with (STATE / name).open("x", encoding="utf-8") as stream:
        stream.write(value + "\n")


def main():
    os.umask(0o077)
    if STATE.exists():
        print(f"Existing workspace configuration: {STATE}")
        return
    passwords = {name: secrets.token_hex(24) for name in ("analyst", "reviewer")}
    hashes = {name: password_hash(password) for name, password in passwords.items()}
    db_password = secrets.token_hex(32)
    proxy_secret = secrets.token_hex(32)
    collector = secrets.token_hex(32)

    config = {
        "tenants": ["local"],
        "collectors": [
            {"tenant": "local", "source": "sandbox", "sha256": hashlib.sha256(collector.encode()).hexdigest()},
        ],
        "memberships": [
            {"subject": "analyst", "tenant": "local", "role": "analyst",
             "response_scopes": ["response:request"], "compliance_exports": True},
            {"subject": "reviewer", "tenant": "local", "role": "analyst",
             "response_scopes": ["response:review"]},
        ],
    }
    gateway = f"""{{
    admin off
    auto_https off
    persist_config off
}}
http://:8080 {{
    @intake {{
        path /api/v1/ingest/events
        method POST
    }}
    handle @intake {{
        reverse_proxy app:8080 {{
            header_up -X-Omnitrix-Subject
            header_up -X-Omnitrix-Proxy-Secret
        }}
    }}
    handle {{
        basic_auth {{
            analyst {hashes["analyst"]}
            reviewer {hashes["reviewer"]}
        }}
        reverse_proxy app:8080 {{
            header_up -Authorization
            header_up X-Omnitrix-Subject {{http.auth.user.id}}
            header_up X-Omnitrix-Proxy-Secret {proxy_secret}
        }}
    }}
}}"""
    STATE.mkdir(mode=0o700)
    write("config.json", json.dumps(config, indent=2))
    write("credentials.json", json.dumps({"users": passwords, "collector_token": collector}, indent=2))
    write("db-admin-password", secrets.token_hex(32))
    write("db-app-password", db_password)
    write("db-archive-password", secrets.token_hex(32))
    write("database-url", f"postgres://omnitrix_app:{db_password}@db:5432/omnitrix?sslmode=disable")
    write("proxy-secret", proxy_secret)
    write("Caddyfile", gateway)
    write("compose.env", f"OMNITRIX_UID={os.getuid()}\nOMNITRIX_GID={os.getgid()}")
    print(f"Local credentials saved to {STATE / 'credentials.json'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, IndexError):
        sys.exit("Could not initialize the workspace. Check that Python and htpasswd (Apache utilities) are installed.")
