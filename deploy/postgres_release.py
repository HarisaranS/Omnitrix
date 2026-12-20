#!/usr/bin/env python3
"""Create encrypted backups and prepare an isolated database for upgrade or rollback."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from restore_drill import assert_empty_target, db_env, query


ARCHIVE = "backup.dump.gpg"
MANIFEST = "manifest.json"
MIGRATION_DIR = Path(__file__).resolve().parents[1] / "db"


def private_directory(path):
    if not path.is_absolute() or not path.is_dir() or path.stat().st_mode & 0o077:
        raise RuntimeError("use an absolute private directory with mode 0700")
    return path


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync_path(path):
    with os.fdopen(os.open(path, os.O_RDONLY), "rb") as stream:
        os.fsync(stream.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def gpg():
    home = private_directory(Path(os.environ["OMNITRIX_GPG_HOME"]))
    return ["gpg", "--no-options", "--batch", "--no-tty", "--homedir", str(home)]


def migrations():
    result = {}
    for path in MIGRATION_DIR.glob("[0-9][0-9][0-9]_*.sql"):
        number = int(path.name[:3])
        if number in result:
            raise RuntimeError("duplicate migration version")
        result[number] = path
    return result


def validate_version(version):
    if type(version) is not int or version not in migrations():
        raise RuntimeError("schema version is outside the known release migrations")
    return version


def backup():
    source = os.environ["OMNITRIX_BACKUP_SOURCE"]
    version = validate_version(int(os.environ["OMNITRIX_BACKUP_SCHEMA_VERSION"]))
    root = private_directory(Path(os.environ["OMNITRIX_BACKUP_DIR"]))
    fingerprint = os.environ["OMNITRIX_BACKUP_RECIPIENT"].upper()
    if not re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", fingerprint):
        raise RuntimeError("configure the full fingerprint of the imported backup recipient")
    encryption = gpg() + ["--trust-model", "always", "--recipient", fingerprint]
    taken = datetime.now(timezone.utc)
    name = "omnitrix-" + taken.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex
    with TemporaryDirectory(dir=root, prefix=".incomplete-") as temp:
        staging = Path(temp) / name
        staging.mkdir(mode=0o700)
        archive = staging / ARCHIVE
        dump_args = ["pg_dump", "--no-password", "--format=custom", "--schema=omnitrix",
                     "--exclude-table-data=omnitrix.oidc_flows", "--exclude-table-data=omnitrix.oidc_sessions"]
        with subprocess.Popen(dump_args, env=db_env(source), stdout=subprocess.PIPE) as dump:
            try:
                subprocess.run(encryption + ["--output", str(archive), "--encrypt"],
                               stdin=dump.stdout, check=True)
            finally:
                dump.stdout.close()
            if dump.wait() != 0:
                raise RuntimeError("database dump failed")
        if archive.stat().st_size == 0:
            raise RuntimeError("encrypted backup was empty")
        manifest = {
            "format": 1,
            "captured_at": taken.isoformat(),
            "schema_version": version,
            "sha256": checksum(archive),
            "bytes": archive.stat().st_size,
        }
        metadata = staging / MANIFEST
        metadata.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")
        for path in (archive, metadata):
            sync_path(path)
        sync_directory(staging)
        destination = root / name
        staging.rename(destination)
        sync_directory(root)
        print(destination)


def restore(args):
    archive = args.artifact / ARCHIVE
    metadata = args.artifact / MANIFEST
    with metadata.open(encoding="utf8") as stream:
        manifest = json.loads(stream.read(8193))
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        raise RuntimeError("unsupported backup manifest")
    version = validate_version(manifest.get("schema_version"))
    if archive.stat().st_size != manifest.get("bytes") or checksum(archive) != manifest.get("sha256"):
        raise RuntimeError("encrypted archive failed its integrity check")
    available = migrations()
    pending = []
    if args.command == "rehearse":
        through = validate_version(args.through)
        if through < version or any(n not in available for n in range(version + 1, through + 1)):
            raise RuntimeError("rehearsal requires contiguous forward migrations")
        pending = [available[n] for n in range(version + 1, through + 1)]

    target = args.target_service
    if query(target, "SELECT current_database()") != args.target_database:
        raise RuntimeError("restore service does not match the named target database")
    assert_empty_target(target)
    scratch = private_directory(args.scratch)
    with TemporaryDirectory(dir=scratch, prefix=".omnitrix-decrypt-") as tmp:
        plain = Path(tmp) / "backup.dump"
        # Verify decryption before any archive bytes reach PostgreSQL.
        subprocess.run(gpg() + ["--output", str(plain), "--decrypt", str(archive)], check=True)
        subprocess.run(["pg_restore", "--list", str(plain)], stdout=subprocess.DEVNULL, check=True)
        assert_empty_target(target)
        subprocess.run(["pg_restore", "--exit-on-error", "--single-transaction", "--no-password",
                        "--dbname", "service=" + target, str(plain)], env=db_env(target), check=True)
    for migration in pending:
        print(f"Applying {migration.name}", flush=True)
        subprocess.run(["psql", "-Xq", "--no-password", "-v", "ON_ERROR_STOP=1", "-f", str(migration)],
                       env=db_env(target), check=True)
    print(f"Prepared {args.target_database} at schema {args.through if pending else version}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(required=True, dest="command")
    subcommands.add_parser("backup")
    for name in ("restore", "rehearse"):
        command = subcommands.add_parser(name)
        command.add_argument("--artifact", required=True, type=Path)
        command.add_argument("--target-service", required=True)
        command.add_argument("--target-database", required=True)
        command.add_argument("--scratch", required=True, type=Path)
        if name == "rehearse":
            command.add_argument("--through", required=True, type=int)
    args = parser.parse_args()
    if args.command == "backup":
        backup()
    else:
        restore(args)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (RuntimeError, KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"PostgreSQL release operation failed: {type(error).__name__}", file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(error, file=sys.stderr)
        sys.exit(1)
