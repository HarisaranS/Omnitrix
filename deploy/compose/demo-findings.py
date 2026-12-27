"""Populate the loopback demo only, after demo-finding-assets.sql."""
import base64
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def seed():
    token = json.loads(Path(".omnitrix-local/credentials.json").read_text())["users"]["analyst"]
    auth = base64.b64encode(("analyst:" + token).encode()).decode()
    client = build_opener(ProxyHandler({}), NoRedirect())

    def call(path, data=None, method="GET"):
        req = Request("http://127.0.0.1:8080/api/v1/tenants/local/" + path,
                      method=method, data=json.dumps(data).encode() if data else None,
                      headers={"Authorization": "Basic " + auth, "Content-Type": "application/json",
                               "X-Omnitrix-Request": "analyst-console"})
        with client.open(req, timeout=10) as response:
            return json.load(response)

    hosts = {a["hostname"]: a for a in call("assets")["items"]}
    existing = {f["reference"] for f in call("findings?state=all&q=DEMO-VM-")["items"]}
    today = datetime.now(timezone.utc).date()
    for ref, name, title, component, cvss, exploited, days, steps in [
        ("DEMO-VM-01", "payments", "Payment gateway security update", "Gateway service", 9.4, True, -2, ["working"]),
        ("DEMO-VM-02", "portal", "Outdated web runtime", "Web runtime", 8.1, False, 3, ["working", "review"]),
        ("DEMO-VM-03", "support", "Desktop client update required", "Support client", 5.2, False, 10, []),
        ("DEMO-VM-04", "portal", "Legacy component removed", "Export module", 6.5, False, 7, ["working", "review", "verified"]),
    ]:
        if ref in existing:
            continue
        asset = hosts["demo-" + name + ".example.test"]
        common = dict(owner=asset["owner"], due=str(today + timedelta(days=days)))
        record = call("findings", dict(common, asset_id=asset["id"], reference=ref, title=title,
                      component=component, cvss=cvss, exploited=exploited,
                      note="Synthetic demo finding. Review the affected version and apply the approved update."), "POST")
        for state in steps:
            note = {"working": "Demo change scheduled with the service owner.",
                    "review": "Simulated update completed. Awaiting validation.",
                    "verified": "Simulated rescan confirmed component removal."}[state]
            record = call("findings/" + record["id"], dict(common, revision=record["revision"],
                          state=state, note=note), "PATCH")
        print("Created", ref)


if __name__ == "__main__":
    seed()
