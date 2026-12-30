import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testDetections({ page, reviewer, secret, url, tenant, otherTenant, token, otherToken }) {
  function call(subject, path, input) {
    return fetch(url + "/api/v1/tenants/" + path, {
      method: input === undefined ? "GET" : "POST",
      headers: {
        "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
        "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console",
      },
      body: input === undefined ? undefined : JSON.stringify(input),
    });
  }
  const owner = "browser-analyst";
  const approver = "browser-reviewer";
  const title = "Unexpected cloud API activity";
  const path = tenant + "/rules";
  async function intake(records, credential = token) {
    const response = await fetch(url + "/api/v1/ingest/events", {
      method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
      body: JSON.stringify({ records: records.map(([id, actor]) => ({
        id, event: { schema_version: "1.3.0", time: Date.now(), class_uid: 6003,
          activity_id: 0, status_id: 2, actor },
      })) }),
    });
    assert.equal(response.status, 200);
    assert((await response.json()).every((item) => item.status === "accepted"));
  }
  async function drain() {
    for (let i = 0; i < 50; i++) {
      const response = await call(owner, tenant + "/operations");
      assert.equal(response.status, 200);
      if ((await response.json()).pending === 0) return;
      await setTimeout(100);
    }
    assert.fail("Detection queue did not drain");
  }
  async function managedAlerts(ruleID) {
    const response = await call(owner, tenant + "/alerts");
    assert.equal(response.status, 200);
    return (await response.json()).items.filter((item) => item.rule_id === ruleID);
  }

  async function coverage(workspace, expected) {
    const response = await call(owner, workspace + "/dashboard");
    assert.equal(response.status, 200);
    const { attack_coverage: rows, attack_matrix: matrix } = await response.json();
    const cloudAccounts = matrix.techniques.find(({ id }) => id === "T1078.004");
    assert(cloudAccounts.tactics.includes("initial-access"));
    assert(cloudAccounts.tactics.includes("persistence"));
    assert.equal(new Set(matrix.techniques.map(({ id }) => id)).size, matrix.techniques.length);
    assert.deepEqual(rows.filter(({ id }) => id === "T1078.004").map(({ rules }) => rules), expected);
    const phishing = rows.find(({ id }) => id === "T1566");
    assert.equal(phishing.rules, 1);
    assert.equal(phishing.active_rules[0].origin, "repository");
    const active = rows.find(({ id }) => id === "T1078.004")?.active_rules ?? [];
    assert.deepEqual(active.map(({ title, version, origin }) => [title, version, origin]),
      expected.length ? [[title, 1, "workspace"]] : []);
    assert.equal(rows.some(({ active_rules }) => active_rules.some((rule) => rule.title === title)), expected.length > 0);
  }

  await page.getByLabel("Workspace",{exact:true}).selectOption(tenant);
  await page.getByRole("button", { name: "Rules", exact: true }).click();
  await page.getByRole("button", { name: "New rule", exact: true }).click();
  await page.getByLabel("Rule title").fill(title);
  await page.getByLabel("Severity").selectOption("high");
  await page.getByLabel("Event class").selectOption("6003");
  await page.getByLabel("Status ID", { exact: true }).fill("2");
  await page.getByLabel("Exact source (optional)").fill("browser-fixture");
  await page.getByRole("combobox",{name:"Tactic",exact:true}).selectOption("initial-access");
  await page.getByLabel("Find technique").fill("Cloud Accounts");
  await page.getByRole("button",{name:/^T1078.004 · Cloud Accounts/}).click();
  assert.equal(await page.getByLabel("MITRE ATT&CK technique IDs").inputValue(),"T1078.004");
  await page.getByRole("group",{name:"Detection logic"}).getByText("API activity",{exact:true}).waitFor();
  await page.getByLabel("Suppression minutes (0 disables)").fill("1440");
  await page.getByRole("button", { name: "Save draft", exact: true }).click();
  await page.getByRole("button", { name: title + " · v1 draft", exact: true }).waitFor();

  const catalog = await call(owner, path);
  assert.equal(catalog.status, 200);
  const rule = (await catalog.json()).items.find((item) => item.definition.title === title);
  assert(rule);
  assert.deepEqual(rule.definition.attack_techniques, ["T1078.004"]);
  for (const ids of [["T9999"], ["T1078.004", "T1078.004"]]) {
    assert.equal((await call(owner, path, { ...rule.definition, attack_techniques: ids })).status, 400);
  }
  await coverage(tenant, []);
  await coverage(otherTenant, []);
  const history = path + "/" + rule.id + "/versions";
  const v1 = history + "/1";
  assert.equal((await call(approver, v1 + "/decision", { decision: "publish" })).status, 409);
  assert.equal((await call(owner, otherTenant + "/rules/" + rule.id + "/versions", rule.definition)).status, 404);

  const historical = Array.from({ length: 8 }, (_, index) => "historical-api-event-" + index);
  await intake(historical.map(id => [id, "dry-run-actor"]));
  await intake([["foreign-api-event", "dry-run-actor"]], otherToken);
  await drain();
  assert.equal((await managedAlerts(rule.id)).length, 0);
  await page.getByRole("button", { name: "Run historical dry run", exact: true }).click();
  await page.getByText(/8 matches in \d+ events? before suppression/).waitFor();
  const summary = await call(owner, path + "?view=summary");
  assert.equal(summary.status, 200);
  const tested = (await summary.json()).items.find(item => item.id === rule.id);
  assert(tested.tested_at && !tested.last_dry_run);
  const samples = page.getByRole("list", { name: "Dry-run evidence", exact: true }).getByRole("link");
  const firstPage = await samples.allTextContents();
  assert.equal(firstPage.length, 5);
  await page.getByRole("button", { name: "Next samples" }).click();
  const secondPage = await samples.allTextContents();
  assert.deepEqual([...firstPage, ...secondPage].sort(), historical);
  const eventPage = await page.context().newPage();
  try {
    await eventPage.goto(new URL(await samples.first().getAttribute("href"), url).href);
    await eventPage.getByRole("heading", { name: secondPage[0], exact: true }).waitFor();
  } finally {
    await eventPage.close();
  }
  await page.getByRole("button", { name: "Previous samples" }).click();
  assert.deepEqual(await samples.allTextContents(), firstPage);
  assert.equal(await page.getByRole("link", { name: "foreign-api-event" }).count(), 0);
  assert.equal((await call(owner, v1 + "/decision", { decision: "publish" })).status, 409);
  assert.equal((await managedAlerts(rule.id)).length, 0);

  await reviewer.getByRole("button", { name: "Rules", exact: true }).click();
  await reviewer.getByRole("button",{name:/^Awaiting review ·/}).click();
  await reviewer.getByLabel("Search rules").fill("T1078.004");
  await reviewer.getByRole("button", { name: title + " · v1 draft", exact: true }).click();
  await reviewer.getByText(/8 matches in \d+ events? before suppression/).waitFor();
  await reviewer.getByRole("button", { name: "Approve and publish", exact: true }).click();
  await reviewer.getByRole("button", { name: /^All rules ·/ }).click();
  await reviewer.getByRole("button", { name: title + " · v1 published", exact: true }).waitFor();

  await coverage(tenant, [1]);
  await coverage(otherTenant, []);
  await page.getByRole("button", { name: "Dashboards", exact: true }).click();
  await page.getByRole("button", { name: "Analytics", exact: true }).click();
  await page.getByText("Detection and resolution times", { exact: true }).click();
  await page.getByText("Mean time to detect", { exact: true }).waitFor();
  await page.getByText("Mean time to case disposition", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Coverage", exact: true }).click();
  const heatmap = page.getByRole("group", { name: "Tactic coverage heatmap" });
  await heatmap.getByRole("button", { name: /^Initial Access / }).click();
  const techniqueTable = page.getByRole("region", { name: "ATT&CK techniques" });
  const technique = techniqueTable.getByRole("link", { name: "T1078.004", exact: true });
  await technique.waitFor();
  assert.equal(await technique.getAttribute("href"), "https://attack.mitre.org/techniques/T1078/004/");
  const cloudRow = techniqueTable.getByRole("row").filter({ has: page.getByRole("link", { name: "T1078.004", exact: true }) });
  await cloudRow.getByText("1 active rule", { exact: true }).click();
  await cloudRow.getByText(title, { exact: true }).waitFor();
  await cloudRow.getByText("v1 · high · Workspace · browser-fixture", { exact: true }).waitFor();
  await page.getByLabel("Technique coverage", { exact: true }).selectOption("uncovered");
  await techniqueTable.getByText("Uncovered", { exact: true }).first().waitFor();
  assert.equal(await technique.count(), 0);
  await page.getByLabel("Technique coverage", { exact: true }).selectOption("mapped");
  await heatmap.getByRole("button", { name: /^Persistence / }).click();
  await technique.waitFor();
  await page.getByLabel("Workspace",{exact:true}).selectOption(otherTenant);
  await page.getByRole("button", { name: "Dashboards", exact: true }).click();
  await page.getByRole("button", { name: "Analytics", exact: true }).click();
  await page.getByRole("button", { name: "Coverage", exact: true }).click();
  await heatmap.getByRole("button", { name: /^Initial Access / }).click();
  await page.getByLabel("Technique coverage", { exact: true }).selectOption("uncovered");
  await cloudRow.getByText("Uncovered", { exact: true }).waitFor();
  assert.equal(await cloudRow.getByText(title, { exact: true }).count(), 0);
  await page.getByLabel("Workspace",{exact:true}).selectOption(tenant);
  await page.getByRole("button", { name: "Dashboards", exact: true }).click();

  await intake([["duplicate-actor-a", "same-actor"], ["duplicate-actor-b", "same-actor"], ["distinct-actor", "other-actor"]]);
  await drain();
  const firstAlerts = await managedAlerts(rule.id);
  assert.equal(firstAlerts.length, 2);
  assert(firstAlerts.every((alert) => alert.rule_version === 1));

  const button=(tab,name)=>tab.getByRole("button",{name,exact:true});
  await button(page,"Automation").click();
  await button(page,"New playbook").click();
  const builder=page.getByRole("form",{name:"New playbook"});
  await builder.getByLabel("Playbook name").fill("Cloud escalation");
  await builder.getByLabel("Defensive action").selectOption("priority_review");
  await builder.getByLabel("Alert severity").selectOption("high");
  await button(builder,"Add step").click();
  const second=builder.getByRole("group",{name:"Step 2"});
  await second.getByLabel("Defensive action").selectOption("hold_disposition");
  await second.getByLabel("Case status").selectOption("investigating");
  await builder.locator('.soar-canvas li[data-kind=action]').first().locator('.soar-drag-handle')
    .dragTo(builder.locator('.soar-canvas li[data-kind=action]').last().getByRole("button"));
  assert.equal(await builder.getByRole("group",{name:"Step 2"}).getByLabel("Defensive action").inputValue(),"priority_review");
  await button(builder,"Save playbook").click();
  await button(page.getByRole("article").filter({hasText:"Cloud escalation"}),"Configure trigger").click();
  await button(page,"Enable trigger").click();
  await button(page,"Remove trigger").waitFor();
  assert.deepEqual(await (await call(owner,otherTenant+"/automation/triggers")).json(),[]);
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("button", { name: new RegExp(title) }).first().click();
  await page.getByRole("button", { name: "Open case", exact: true }).click();
  await page.getByText("Case details", { exact: true }).waitFor();
  await page.getByRole("heading", { name: title, exact: true }).waitFor();

  const pending=await (await call(owner,tenant+"/automation?state=pending")).json();
  const triggered=pending.items.filter(r=>r.authored_title==="Cloud escalation");
  assert.equal(triggered.length,1);
  const run=triggered[0];
  assert.deepEqual(run.steps.map(s=>[s.action,s.matches]),[["hold_disposition",false],["priority_review",true]]);
  const casePath=tenant+"/cases/"+run.case_id;
  assert.equal((await call(owner,casePath+"/responses/"+run.id+"/approve",{})).status,403);
  assert.equal((await (await call(owner,casePath)).json()).priority_review,false);
  await button(reviewer,"Automation").click();
  const record=reviewer.getByRole("article").filter({hasText:"Cloud escalation"});
  const runDetails=reviewer.getByRole("region",{name:"Run details"});
  await record.getByRole("button").click();
  await button(runDetails,"Approve and execute").click();
  await runDetails.getByRole("heading",{name:"Cloud escalation · Active"}).waitFor();
  assert.equal((await (await call(owner,casePath)).json()).priority_review,true);
  await button(reviewer,"Execution history").click();
  await record.getByRole("button").first().click();
  await button(runDetails,"Rollback").click();
  await runDetails.getByRole("heading",{name:"Cloud escalation · Rolled back"}).waitFor();
  assert.equal((await (await call(owner,casePath)).json()).priority_review,false);
  await button(page,"Automation").click();
  await button(page,"Triggers").click();
  await button(page,"Remove trigger").click();
  await page.getByText("No automatic triggers enabled.").waitFor();
  await button(page,"Playbooks").click();
  await page.getByRole("searchbox",{name:"Search playbooks"}).fill("missing playbook");
  await page.getByText("No matching playbooks.").waitFor();
  await page.getByRole("searchbox",{name:"Search playbooks"}).fill("Cloud escalation");
  await button(page.getByRole("article").filter({hasText:"Cloud escalation"}),"Test on case").click();
  await page.getByLabel("Target case").selectOption(run.case_id);
  const responsePane=page.getByRole("region",{name:"Response preview"});
  await button(responsePane,"Dry run").click();
  await responsePane.getByText(/Condition matched/).waitFor();
  await responsePane.getByLabel("Response reason").fill("Review this manual response before acting.");
  await button(responsePane,"Request approval").click();
  await responsePane.getByText("Cloud escalation · Pending approval").waitFor();
  await button(reviewer,"Approvals").click();
  await record.getByRole("button").click();
  await button(runDetails,"Reject").click();
  await reviewer.getByRole("status").filter({hasText:"Rejected"}).waitFor();
  await button(reviewer,"Execution history").click();
  await reviewer.getByLabel("Run status").selectOption("rejected");
  await record.getByRole("button").click();
  await runDetails.getByRole("heading",{name:"Cloud escalation · Rejected"}).waitFor();
  await runDetails.getByRole("region",{name:"Playbook flow"}).getByText("Not run").first().waitFor();
  assert.equal((await (await call(owner,casePath)).json()).priority_review,false);
  assert.deepEqual((await (await call(owner,otherTenant+"/automation?state=rejected")).json()).items,[]);
  console.log("Automation passed: authoring, trigger setup and removal, manual dry run, independent approval, execution, rejection, rollback, filtered history and workspace isolation");

  await page.getByRole("button", { name: "Rules", exact: true }).click();
  await page.getByRole("button", { name: title + " · v1 published", exact: true }).click();
  await page.getByRole("button", { name: "Draft next version", exact: true }).click();
  assert.equal(await page.getByLabel("MITRE ATT&CK technique IDs").inputValue(), "T1078.004");
  await page.getByLabel("Enable after publishing").uncheck();
  await page.getByRole("button", { name: "Save draft", exact: true }).click();
  await page.getByRole("button", { name: title + " · v2 draft", exact: true }).waitFor();

  await page.getByRole("region",{name:"Version comparison"}).getByText("Disabled",{exact:true}).waitFor();
  await page.locator(".rule-row").filter({hasText:title}).getByText("v1 active").waitFor();
  await coverage(tenant, [1]);
  await intake([["before-disable", "new-actor"]]);
  await drain();
  assert.equal((await managedAlerts(rule.id)).length, 3);

  await reviewer.reload();
  await reviewer.getByRole("button", { name: "Rules", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " · v2 draft", exact: true }).click();
  await reviewer.getByRole("button", { name: "Run historical dry run", exact: true }).click();
  await reviewer.getByRole("button", { name: "Approve and publish", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " · v2 published", exact: true }).waitFor();

  await coverage(tenant, []);
  await intake([["after-disable", "post-publish-actor"]]);
  await drain();
  assert.equal((await managedAlerts(rule.id)).length, 3);
  const versions = await call(owner, history);
  assert.equal(versions.status, 200);
  assert.deepEqual((await versions.json()).items.map((item) => [item.version, item.state, item.definition.enabled]),
    [[2, "published", false], [1, "superseded", true]]);
  const ruleDetails = reviewer.getByRole("region", { name: "Rule details", exact: true });
  await ruleDetails.getByRole("combobox", { name: "Version", exact: true }).selectOption("1");
  await ruleDetails.locator(".rule-version-card[aria-label='Version 1 · superseded']").waitFor();
  await ruleDetails.getByRole("combobox", { name: "Version", exact: true }).selectOption("2");
  await ruleDetails.locator(".rule-version-card[aria-label='Version 2 · published']").waitFor();
  const proposed = await call(owner, history, { ...rule.definition, title: title + " revision" });
  assert.equal(proposed.status, 201);
  await reviewer.getByRole("button", { name: "Refresh rules", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " revision · v3 draft", exact: true }).waitFor();
  await ruleDetails.getByRole("combobox", { name: "Version", exact: true }).selectOption("3");
  assert(await ruleDetails.getByRole("button", { name: "Approve and publish", exact: true }).isDisabled());
  await ruleDetails.getByRole("button", { name: "Reject draft", exact: true }).click();
  await reviewer.getByRole("button", { name: title + " revision · v3 rejected", exact: true }).waitFor();
  assert.equal((await (await call(owner, path)).json()).published[rule.id].version, 2);
  await page.getByLabel("Workspace",{exact:true}).selectOption(otherTenant);
  await page.getByRole("button", { name: "Rules", exact: true }).click();
  await page.getByText("No tenant rules yet.").waitFor();
  console.log("Detection workflow passed: drafts, historical dry runs, independent approval, suppression, case creation, version history, tactic heatmap and workspace-scoped rule drill-down");
}
