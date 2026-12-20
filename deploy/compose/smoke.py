#!/usr/bin/env python3
"""Exercise the authenticated local bundle without displaying its credentials."""

import argparse
import base64
import json
from pathlib import Path
import secrets
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener



class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--origin", default="http://127.0.0.1:8080")
    parser.add_argument("--credentials", type=Path, default=Path(".omnitrix-local/credentials.json"))
    parser.add_argument("--save-state", type=Path)
    parser.add_argument("--verify-state", type=Path)
    parser.add_argument("--expect-gateway")
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if origin.scheme != "http" or origin.hostname != "127.0.0.1" or origin.username or origin.password or origin.path not in ("", "/") or origin.query or origin.fragment:
        raise RuntimeError("the smoke test accepts only a plain loopback origin")
    credentials = json.loads(args.credentials.read_text(encoding="utf-8"))
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(path, method="GET", data=None, user="analyst", status=200):
        headers = {}
        if user:
            headers["Authorization"] = "Basic " + base64.b64encode(
                (user + ":" + credentials["users"][user]).encode()
            ).decode()
        if path == "ingest/events":
            headers["Authorization"] = "Bearer " + credentials["collector_token"]
        body = None
        if data is not None:
            headers.update({"Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console"})
            body = json.dumps(data).encode()
        request = Request(args.origin.rstrip("/") + "/api/v1/" + path, data=body, headers=headers, method=method)
        try:
            with opener.open(request, timeout=5) as response:
                if response.status != status:
                    raise RuntimeError(f"{method} {path} returned {response.status}, expected {status}")
                if args.expect_gateway and response.headers.get("X-Omnitrix-Gateway") != args.expect_gateway:
                    actual = response.headers.get("X-Omnitrix-Gateway")
                    raise RuntimeError(f"response used gateway {actual}, expected {args.expect_gateway}")
                return json.load(response)
        except HTTPError as error:
            if error.code != status:
                raise RuntimeError(f"{method} {path} returned {error.code}, expected {status}") from None
            return None

    call("session", user=None, status=401)
    assert call("session")[0]["tenant"] == "local"
    root = "tenants/local"
    if args.verify_state:
        stored = json.loads(args.verify_state.read_text(encoding="utf-8"))
        replay = call("ingest/events", "POST", stored["batch"])
        assert [row["status"] for row in replay] == ["duplicate", "duplicate"]
        existing = call(root + "/cases/" + stored["case"])
        assert existing["status"] == "benign" and existing["revision"] == stored["revision"]
        print("Verified earlier event acknowledgements and case disposition survived.")
    event_id = "smoke-" + secrets.token_hex(8)
    stamp = time.time_ns() // 1_000_000
    batch = {"records": [
        {"id": event_id, "event": {"schema_version": "1.3.0", "time": stamp,
                                  "class_uid": 3002, "activity_id": 1, "status_id": 2,
                                  "actor": event_id, "message": "Omnitrix deployment smoke test"}},
        {"id": event_id + "-related", "event": {"schema_version": "1.3.0", "time": stamp - 1000,
                                               "class_uid": 3002, "activity_id": 1, "status_id": 1,
                                               "actor": event_id}},
    ]}
    result = call("ingest/events", "POST", batch)
    assert [row["status"] for row in result] == ["accepted", "accepted"]
    alert = None
    deadline = time.monotonic() + 25
    while alert is None and time.monotonic() < deadline:
        found = call(root + "/events?actor=" + event_id)
        alert = next((row["alert_id"] for row in found["items"] if row.get("alert_id")), None)
        if alert is None:
            time.sleep(0.25)
    if not alert:
        raise RuntimeError("detection was not available before the timeout")
    case = call(root + "/alerts/" + alert + "/case", "POST", {}, status=201)
    case_path = root + "/cases/" + case["id"]
    plan = call(case_path + "/responses/preview", "POST", {"playbook": "priority_review", "duration_minutes": 5})
    plan.pop("effect")
    plan["reason"] = "Deployment verification"
    response = call(case_path + "/responses", "POST", plan, status=201)
    path = case_path + "/responses/" + response["id"]
    call(path + "/approve", "POST", {}, status=403)
    assert call(path + "/approve", "POST", {}, user="reviewer")["state"] == "active"
    assert call(path + "/rollback", "POST", {}, user="reviewer")["state"] == "rolled_back"
    case = call(case_path, "PATCH", {"status": "benign", "note": "Deployment smoke fixture.", "revision": case["revision"]})
    assert case["status"] == "benign"
    for framework in ("soc2", "iso27001"):
        report = call(root + "/compliance/reports", "POST", {"framework": framework, "days": 1})
        assert report["tenant"] == "local"
        assert {row["kind"] for section in report["sections"] for row in section["evidence"]} >= {"case", "event", "audit"}
    if args.save_state:
        args.save_state.write_text(json.dumps({"case": case["id"], "revision": case["revision"], "batch": batch}), encoding="utf-8")
    print("Verified gateway authentication, ingestion, detection, evidence search, response approval and rollback, case disposition, SOC 2 and ISO 27001 reports.")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, KeyError, OSError, ValueError, RuntimeError) as error:
        print(f"Smoke test failed: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
