#!/usr/bin/env python3
"""Create the private configuration for a loopback-only Omnitrix deployment."""

import argparse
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


def write(directory, name, value):
    with (directory / name).open("x", encoding="utf-8") as stream:
        stream.write(value + "\n")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=STATE)
    parser.add_argument("--refresh-gateway", action="store_true")
    parser.add_argument("--database-ha", action="store_true", help="generate replication credentials for the local failover lab")
    args = parser.parse_args()
    directory = args.directory.resolve()
    existing = directory.exists()
    if existing and not args.refresh_gateway:
        print(f"Existing workspace configuration: {directory}")
        return
    if existing:
        passwords = json.loads((directory / "credentials.json").read_text())["users"]
        proxy_secret = (directory / "proxy-secret").read_text().strip()
        if len(proxy_secret) != 64 or any(ch not in "0123456789abcdef" for ch in proxy_secret):
            raise ValueError("invalid existing proxy secret")
    else:
        passwords = {name: secrets.token_hex(24) for name in ("analyst", "reviewer")}
        proxy_secret = secrets.token_hex(32)
    hashes = {name: password_hash(password) for name, password in passwords.items()}
    db_password = secrets.token_hex(32)
    collector = secrets.token_hex(32)

    config = {
        "tenants": ["local"],
        "collectors": [
            {"tenant": "local", "source": "sandbox", "sha256": hashlib.sha256(collector.encode()).hexdigest()},
        ],
        "memberships": [
            {"subject": "analyst", "tenant": "local", "role": "analyst",
             "detection_scopes": ["rules:author"], "response_scopes": ["response:request"], "compliance_exports": True},
            {"subject": "reviewer", "tenant": "local", "role": "analyst",
             "detection_scopes": ["rules:review"], "response_scopes": ["response:review"]},
        ],
    }
    gateway = f"""{{
    admin off
    auto_https off
    persist_config off
}}
http://:8080 {{
    header X-Omnitrix-Gateway {{$OMNITRIX_GATEWAY_ID:gateway}}
    handle /__gateway_health {{
        respond 200
    }}
    @intake {{
        path /api/v1/ingest/events /api/v1/ingest/status
        method POST
    }}
    handle @intake {{
        reverse_proxy {{$OMNITRIX_UPSTREAM:app:8080}} {{
            health_uri /readyz
            health_interval 2s
            health_timeout 1s
            fail_duration 3s
            lb_try_duration 3s
            lb_retry_match {{
                method GET HEAD
                not path /auth/*
            }}
            header_up -X-Omnitrix-Subject
            header_up -X-Omnitrix-Proxy-Secret
        }}
    }}
    handle {{
        basic_auth {{
            analyst {hashes["analyst"]}
            reviewer {hashes["reviewer"]}
        }}
        reverse_proxy {{$OMNITRIX_UPSTREAM:app:8080}} {{
            health_uri /readyz
            health_interval 2s
            health_timeout 1s
            fail_duration 3s
            lb_try_duration 3s
            lb_retry_match {{
                method GET HEAD
                not path /auth/*
            }}
            header_up -Authorization
            header_up X-Omnitrix-Subject {{http.auth.user.id}}
            header_up X-Omnitrix-Proxy-Secret {proxy_secret}
        }}
    }}
}}"""
    if existing:
        write(directory, "Caddyfile.new", gateway)
        (directory / "Caddyfile.new").replace(directory / "Caddyfile")
        print(f"Updated gateway configuration: {directory / 'Caddyfile'}")
        return
    directory.mkdir(mode=0o700)
    write(directory, "config.json", json.dumps(config, indent=2))
    write(directory, "credentials.json", json.dumps({"users": passwords, "collector_token": collector}, indent=2))
    write(directory, "db-admin-password", secrets.token_hex(32))
    write(directory, "db-app-password", db_password)
    write(directory, "db-archive-password", secrets.token_hex(32))
    write(directory, "database-url", f"postgres://omnitrix_app:{db_password}@db:5432/omnitrix?sslmode=disable")
    if args.database_ha:
        write(directory, "db-replication-password", secrets.token_hex(32))
        write(directory, "database-quorum-url",
              f"postgres://omnitrix_app:{db_password}@db-router:5432/omnitrix?sslmode=disable&connect_timeout=2")
        write(directory, "database-ha-url",
              f"postgres://omnitrix_app:{db_password}@db:5432,db-standby:5432/omnitrix"
              "?sslmode=disable&target_session_attrs=read-write&connect_timeout=2")
    write(directory, "proxy-secret", proxy_secret)
    write(directory, "Caddyfile", gateway)
    safe_path = str(directory).replace("'", "\\'")
    write(directory, "compose.env", f"OMNITRIX_UID={os.getuid()}\nOMNITRIX_GID={os.getgid()}\nOMNITRIX_LOCAL_DIR='{safe_path}'")
    print(f"Local credentials saved to {directory / 'credentials.json'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, IndexError, ValueError, KeyError):
        sys.exit("Could not initialize the workspace. Check that Python and htpasswd (Apache utilities) are installed.")
