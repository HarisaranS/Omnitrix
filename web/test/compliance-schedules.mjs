import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { setTimeout } from "node:timers/promises";

export async function testComplianceSchedules({ page, url, tenant, otherTenant, secret }) {
  const frameworks = {
    soc2: ["SOC 2", "CC7.2"], iso27001: ["ISO 27001", "A.8.16"],
    pcidss: ["PCI DSS", "10.4"], hipaa: ["HIPAA", "§164.308(a)(1)(ii)(D)"], nistcsf: ["NIST CSF", "DE.AE-02"],
  };
  const button = name => page.getByRole("button",{name,exact:true});
  for (const id of ["pcidss","hipaa","nistcsf"]) {
    await button("Generate").click();
    await page.getByLabel("Framework",{exact:true}).selectOption(id);
    await button("Generate report").click();
    const [name,control] = frameworks[id];
    await page.getByRole("heading",{name:name+" evidence report",exact:true}).waitFor();
    await page.getByLabel("View control").selectOption(control);
    assert.equal(await page.locator(".report-controls > section").count(),1);
    await page.locator('.report-controls a[href*="evidence=event"]').first().waitFor();
    const [download] = await Promise.all([page.waitForEvent("download"),button("Download HTML report").click()]);
    assert.equal(download.suggestedFilename(),"omnitrix-"+id+"-evidence.html");
    const html = await readFile(await download.path(),"utf8");
    assert(html.includes(control));
    for (const kind of ["case","audit","event"]) assert(html.includes(url+"/?evidence="+kind));
  }
  await button("Audit log").click();
  const log = page.getByRole("region",{name:"Workspace audit log"});
  await log.getByLabel("Exact action").fill("compliance.report_generated");
  await button("Search audit log").click();
  const entries = log.getByRole("list",{name:"Audit records"}).getByRole("link");
  await entries.first().waitFor();
  assert((await entries.allTextContents()).every(label=>label==="compliance.report_generated"));
  await log.getByRole("button",{name:"Inspect compliance.report_generated",exact:true}).first().click();
  const inspector=log.getByRole("region",{name:"Audit record details"});
  await inspector.getByRole("heading",{name:"compliance.report_generated",exact:true}).waitFor();
  await inspector.getByRole("link",{name:"Permanent audit link",exact:true}).waitFor();
  await inspector.getByRole("button",{name:"← Audit records",exact:true}).click();
  const [tab] = await Promise.all([page.context().waitForEvent("page"),entries.first().click()]);
  try {
    await tab.getByRole("heading",{name:"compliance.report_generated",exact:true}).waitFor();
    assert.equal(new URL(tab.url()).searchParams.get("tenant"),tenant);
  } finally { await tab.close(); }
  await log.getByLabel("Exact action").fill("missing.action");
  await button("Search audit log").click();
  await log.getByText("No matching audit records in this window.").waitFor();
  await button("Clear filters").click();
  await entries.first().waitFor();
  await button("Schedules").click();
  const panel = page.getByRole("region", { name: "Scheduled compliance reports" });
  const form = panel.getByRole("form", { name: "Compliance schedule editor" });
  const history = panel.getByRole("region", { name: "Scheduled report run history" });
  const root = url + "/api/v1/tenants/";
  const headers = (subject) => ({
    "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret,
  });
  const path = (workspace) => root + workspace + "/compliance/schedules";
  const created = [];
  for (const [name, framework, cadence] of [["Weekly SOC evidence", "soc2", "weekly"], ["Daily ISO evidence", "iso27001", "daily"], ["PCI review","pcidss","weekly"], ["HIPAA review","hipaa","daily"], ["NIST review","nistcsf","weekly"]]) {
    await panel.getByRole("button", { name: "New schedule" }).click();
    await form.getByLabel("Schedule name").fill(name);
    await form.getByLabel("Report framework").selectOption(framework);
    await form.getByLabel("Frequency").selectOption(cadence);
    const [response] = await Promise.all([
      page.waitForResponse((item) => item.url() === path(tenant) && item.request().method() === "POST"),
      form.getByRole("button", { name: "Save schedule" }).click(),
    ]);
    assert.equal(response.status(), 201, await response.text());
    created.push(await response.json());
  }

  for (const schedule of created) {
    const runsURL = path(tenant) + "/" + schedule.id + "/runs";
    let entries = [];
    for (let attempt = 0; attempt < 45; attempt++) {
      const response = await fetch(runsURL, { headers: headers("browser-analyst") });
      assert.equal(response.status, 200, await response.clone().text());
      entries = await response.json();
      if (entries.length) break;
      await setTimeout(200);
    }
    assert.equal(entries.length, 1);
    assert.equal(entries[0].succeeded, true);
    const reportURL = runsURL + "/" + entries[0].id;
    const foreign = await fetch(path(otherTenant) + "/" + schedule.id + "/runs/" + entries[0].id,
      { headers: headers("foreign-only") });
    assert.equal(foreign.status, 404);
    const report = await (await fetch(reportURL, { headers: headers("browser-analyst") })).json();
    assert.equal(report.tenant, tenant);
    assert.equal(report.framework, schedule.framework);
    assert.equal(Date.parse(report.to), Date.parse(entries[0].scheduled_at));
    assert.equal(Date.parse(report.to) - Date.parse(report.from), schedule.days * 86400000);
    const evidence = report.sections.flatMap(({ evidence }) => evidence);
    assert(evidence.length > 0);
    assert(evidence.every(({ href }) => new URL(href, url).searchParams.get("tenant") === tenant));
    await panel.getByRole("button", { name: "Run history for " + schedule.name }).click();
    await history.getByRole("button", { name: "View report" }).click();
    await page.getByRole("heading", { name: frameworks[schedule.framework][0] + " evidence report" }).waitFor();
    await page.getByRole("button", { name: "Schedules", exact: true }).click();
  }

  const schedule = created[0];
  await panel.getByLabel("Find schedule").fill(schedule.name);
  assert.equal(await panel.getByRole("list",{name:"Report schedules",exact:true}).getByRole("listitem").count(),1);
  await panel.getByRole("button", { name: "Pause " + schedule.name }).click();
  await panel.getByRole("button", { name: "Resume " + schedule.name }).waitFor();
  await panel.getByRole("button", { name: "Edit " + schedule.name }).click();
  await form.getByLabel("Lookback days").fill("14");
  await form.getByRole("button", { name: "Save schedule" }).click();
  await form.waitFor({ state: "hidden" });
  await panel.getByRole("listitem").filter({ hasText: schedule.name }).getByText(/14 day lookback/).waitFor();
  await panel.getByRole("button", { name: "Resume " + schedule.name }).click();
  await panel.getByRole("button", { name: "Pause " + schedule.name }).waitFor();
  await panel.getByLabel("Schedule status").selectOption("paused");
  await panel.getByText("No schedules match these filters.").waitFor();
  const response = await fetch(path(otherTenant), { headers: headers("foreign-only") });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), []);
  assert.equal((await fetch(path(tenant), { headers: headers("browser-viewer") })).status, 403);
  const stored = await (await fetch(path(tenant), { headers: headers("browser-analyst") })).json();
  assert(stored.some(({ id, days, enabled }) => id === schedule.id && days === 14 && enabled));
  console.log("Scheduled compliance reports passed: five framework downloads, audit log filters and record access, worker generation, stored evidence, history, pause, edit, resume, and workspace isolation");
}
