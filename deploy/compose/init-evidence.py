#!/usr/bin/env python3
"""Create a local demo issuer once. Refuse partial or existing key sets."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / ".omnitrix-local"


def initialize(state):
    metadata = state.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077 or not (state / "compose.env").is_file()):
        raise SystemExit("Initialize a private, owner-only local workspace first.")
    target = state / "signing"
    if target.is_symlink() or target.exists():
        raise SystemExit("Local signing directory already exists. Existing keys were left unchanged.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=state) as staging:
        keys = Path(staging) / "signing"
        keys.mkdir(mode=0o700)
        for name in ("evidence", "trust"):
            key = keys / (name + ".pem")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out",
                            keys / (name + ".public.pem")], check=True)
        (keys / "demo.env").write_text(
            "OMNITRIX_EVIDENCE_ISSUER=omnitrix-local-demo\n"
            "OMNITRIX_EVIDENCE_SIGNING_KEY_FILE=./.omnitrix-local/signing/evidence.pem\n"
            "OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE=./.omnitrix-local/signing/trust.pem\n",
            encoding="ascii")
        keys.rename(target)
    print("Local-only evidence issuer created. Keep the private files in the signing directory.")


if __name__ == "__main__":
    initialize(STATE)
