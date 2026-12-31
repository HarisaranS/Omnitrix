import { checkHitTargets, selectTheme } from "./theme.mjs";
import assert from "node:assert/strict";

const consolePages = [
  ["Alerts", "Alert queue", "/alerts"],
  ["Notifications", "Case notifications", "/notifications"],
  ["Cases", "Cases", "/cases"],
  ["Events", "Event search", "/events"],
  ["Assets", "Asset inventory", "/assets"],
  ["Vulnerabilities", "Vulnerability management", "/findings"],
  ["Behavior", "User and device behavior", "/behavior"],
  ["Automation", "SOAR automation", "/playbooks"],
  ["Rules", "Detection rules", "/rules"],
  ["Setup", "Workspace setup", "/setup"],
  ["Dashboards", "Command center", "/dashboard"],
  ["Threat intel", "Threat intelligence", "/threat-intel"],
  ["Connectors", "Connectors", "/connectors"],
  ["Operations", "Ingestion operations", "/operations"],
  ["Compliance", "Compliance evidence"],
];

export async function testConsolePages({ browser, origin, tenant, secret }) {
  const headers = (subject) => ({ "X-Omnitrix-Subject": subject, "X-Omnitrix-Proxy-Secret": secret });
  const desktop = await browser.newContext({ extraHTTPHeaders: headers("browser-analyst") });
  try {
    const page = await desktop.newPage();
    const failures = [];
    page.on("pageerror", (err) => failures.push(err.message));
    page.on("response", (response) => {
      if (response.url().startsWith(origin + "/api/") && response.status() >= 500) {
        failures.push(response.status() + " " + new URL(response.url()).pathname);
      }
    });
    await page.goto(origin);
    await page.keyboard.press("Tab");
    assert(await page.getByRole("link", { name: "Skip to content" }).evaluate((link) => link === document.activeElement));
    await page.keyboard.press("Enter");
    assert(await page.getByRole("main").evaluate((main) => main === document.activeElement));
    const nav = page.getByRole("navigation", { name: "Analyst tools" });
    await nav.waitFor();
    assert.equal(await nav.getByRole("button").count(), consolePages.length);

    await page.getByRole("button", { name:"Compact layout", exact:true }).click();
    await page.reload();
    const density = page.getByRole("button", { name:"Compact layout", exact:true });
    await density.waitFor();
    assert.equal(await density.getAttribute("aria-pressed"), "true");
    await density.click();
    for (const width of [1280, 390, 1440, 320]) {
      if (width === 1440) await page.locator(".theme-toggle").click();
      const activate = (tab) => width === 320 || width === 1280 ? tab.press("Enter") : tab.click();
      await page.setViewportSize({ width, height: 844 });
      for (const [label, heading, route] of consolePages) {
        const tab = nav.getByRole("button", { name: new RegExp("^" + label + "(?: \\d+)?$") });
        const current = await tab.getAttribute("aria-current");
        if (route && current !== "page") {
          const request = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/v1/tenants/" + tenant + route,
            { timeout: 8000 });
          await activate(tab);
          const response = await request;
          assert.equal(response.status(), 200, label + " data");
          await response.finished();
        } else {
          await activate(tab);
        }
        await page.getByRole("heading", { name: heading, exact: true }).waitFor();
        assert.equal(await tab.getAttribute("aria-current"), "page");
        const expected = await page.locator(".soc-content").getAttribute("data-page");
        await page.waitForURL(url=>url.searchParams.get("page")===expected && url.searchParams.get("tenant")===tenant);
        if (width===1280) {
          await page.reload();
          await page.getByRole("heading", {name:heading,exact:true}).waitFor();
          assert.equal(await tab.getAttribute("aria-current"),"page");
        }
        await page.getByRole("status").filter({ hasText: /^Loading/ }).first().waitFor({ state: "hidden" });
        const dimensions = await page.evaluate(() => ({
          width: document.documentElement.scrollWidth,
          overflow: Array.from(document.querySelectorAll("main *"))
            .filter((element) => element.getBoundingClientRect().right > innerWidth + 1)
            .slice(0, 5).map((element) => element.tagName + "." + element.className),
        }));
        const theme = await page.locator("html").getAttribute("data-theme");
        assert.equal(theme, width === 1280 || width === 390 ? "dark" : "light");
        if (theme === "light" && label === "Alerts") {
          const palette = await page.evaluate(async () => {
            await document.fonts.ready;
            const color = selector => getComputedStyle(document.querySelector(selector)).backgroundColor;
            return {
              canvas: color(".soc-content"),
              rail: color(".sidebar"),
              fonts: (await document.fonts.load('500 14px "Airy Inter"')).length,
            };
          });
          assert.deepEqual(palette, { canvas: "rgb(243, 245, 250)", rail: width >= 981 ? "rgb(25, 33, 60)" : "rgb(255, 255, 255)", fonts: 1 });
        }
        if (process.env.OMNITRIX_SCREEN_DIR) {
          await page.screenshot({path: process.env.OMNITRIX_SCREEN_DIR + "/" + width + label + ".png"});
        }
        await checkHitTargets(page,label+" "+width);
        assert(dimensions.width <= width, label + " at " + width + "px: " + JSON.stringify(dimensions));
      }
    }
    await page.getByRole("button", { name: "Schedules", exact: true }).click();
    const panel = page.getByRole("region", { name: "Scheduled compliance reports" });
    await panel.getByRole("button", { name: "New schedule" }).click();
    const editor = panel.getByRole("form", { name: "Compliance schedule editor" });
    await editor.getByLabel("Schedule name").fill("Viewport fixture");
    await editor.getByLabel("Report framework").selectOption("iso27001");
    assert(await editor.evaluate((form) => form.getBoundingClientRect().right <= innerWidth && form.scrollWidth <= form.clientWidth),
      "The schedule editor must fit a 320px viewport");
    await editor.getByRole("button", { name: "Cancel" }).click();
    await editor.waitFor({ state: "hidden" });
    assert.deepEqual(failures, []);

    const failureMessage = "Workspace case data temporarily unavailable.";
    await page.route(url => url.origin === origin && url.pathname === "/api/v1/tenants/" + tenant + "/cases", (route) =>
      route.fulfill({ status: 503, json: { error: failureMessage } }), { times: 1 });
    await nav.getByRole("button", { name: "Cases", exact: true }).click();
    const queueError = page.getByRole("alert").filter({ hasText: failureMessage });
    await queueError.waitFor();
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await page.getByRole("region", { name: "Case board", exact: true }).waitFor();
    assert.equal(await queueError.count(), 0);
    assert.deepEqual(failures, ["503 /api/v1/tenants/" + tenant + "/cases"]);

    await nav.getByRole("button", { name: "Alerts", exact: true }).press("Enter");
    const queue = page.getByRole("region", { name: "Alert queue", exact: true });
    const row = queue.getByRole("button", { name: /Failed sign-in/ }).first();
    await row.press("Enter");
    const pane = page.getByRole("region", { name: "Investigation details" });
    assert(await pane.evaluate((element) => element === document.activeElement));
    await pane.getByRole("button", { name: "Open source event", exact: true }).press("Enter");
    await pane.getByRole("heading", { name: "browser-event", exact: true }).waitFor();
    await pane.getByRole("button", { name: "Back to previous evidence" }).press("Enter");
    await pane.getByRole("heading", { name: "Failed sign-in", exact: true }).waitFor();
    assert(await pane.evaluate((element) => element === document.activeElement));
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      "The open investigation panel must fit a 320px viewport");
    await pane.getByRole("button", { name: "Close", exact: true }).focus();
    await page.keyboard.press("Escape");
    await pane.waitFor({ state: "hidden" });
    assert(await row.evaluate((element) => element === document.activeElement));
    await page.waitForURL(url=>url.searchParams.get("page")==="alerts" && !url.searchParams.has("id"));
    await page.goBack();
    await pane.getByRole("heading",{name:"Failed sign-in",exact:true}).waitFor();
    assert.equal(new URL(page.url()).searchParams.get("evidence"),"alert");
    await page.goForward();
    await pane.waitFor({state:"hidden"});
    await page.setViewportSize({width:1366,height:840});
    await row.click();
    await pane.getByRole("button",{name:"Expand details"}).click();
    assert.equal(await queue.isVisible(),false);
    await pane.getByRole("button",{name:"Show list"}).click();
    await queue.waitFor();
    await pane.getByRole("button",{name:"Open source event"}).click();
    await page.waitForURL(url=>url.searchParams.get("evidence")==="event");
    await page.reload();
    await pane.getByRole("heading",{name:"browser-event",exact:true}).waitFor();
    await nav.getByRole("button",{name:"Cases",exact:true}).click();
    await page.waitForURL(url=>url.searchParams.get("page")==="cases" && !url.searchParams.has("evidence"));
    await page.goto(origin+"/?tenant="+tenant+"&page=unknown");
    await page.getByRole("alert").filter({hasText:"invalid"}).waitFor();
    await page.getByRole("link",{name:"Open your workspace"}).click();
    await nav.waitFor();

    // Check every stable subview at desktop and phone widths. Transient report
    // previews, drafts and case responses have their own end-to-end tests.
    for (const theme of ["dark", "light"]) for (const width of [1366, 320]) {
      await page.setViewportSize({ width, height: 850 });
      await selectTheme(page, theme);
      for (const [name, group, views] of [
        ["Dashboards", "Dashboard view", ["Sources", "Coverage", "Analytics", "Overview"]],
        ["Setup", "Setup steps", ["Connector setup", "Entity aliases", "Data policy", "Case deadlines", "Verify pipeline", "Team roles"]],
        ["Automation", "Automation views", ["Triggers", "Manual run", "Approvals", "Execution history", "Playbooks"]],
        ["Operations", "Operations view", ["Failed records", "Source health"]],
        ["Compliance", "Compliance view", ["Schedules", "Audit log", "Generate"]],
      ]) {
        await nav.getByRole("button", {name, exact:true}).click();
        const tabs=page.getByRole(name==="Setup"?"navigation":"group",{name:group});
        for (const view of views) {
          const control=tabs.getByRole("button",{name:view,exact:true});
          await control.click();
          if (width===1366) {
            // Let the previous view finish its data requests before reloading it.
            await page.waitForLoadState("networkidle");
            await page.reload();
          }
          await control.waitFor();
          const state=name==="Setup"?"aria-current":"aria-pressed";
          assert.equal(await control.getAttribute(state), name==="Setup"?"step":"true", name+" / "+view);
          await page.getByRole("status").filter({hasText:/^Loading/}).first().waitFor({state:"hidden"});
          await page.waitForLoadState("networkidle");
          if(view==="Coverage") await page.locator(".attack-heatmap svg").first().waitFor();
          if(view==="Audit log") await page.getByRole("list",{name:"Audit records"}).waitFor();
          if(view==="Source health") await page.locator(".operations-summary").waitFor();
          if(process.env.OMNITRIX_SCREEN_DIR)
            await page.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+width+"-"+name+"-"+view+".png"});
          await checkHitTargets(page,name+" "+view+" "+width);
          assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),name+" / "+view+" overflow at "+width);
        }
      }
    }
    await page.goBack();
    await page.getByRole("button",{name:"Audit log",exact:true,pressed:true}).waitFor();
    await page.goBack();
    await page.getByRole("button",{name:"Schedules",exact:true,pressed:true}).waitFor();
    await page.goForward();
    await page.getByRole("button",{name:"Audit log",exact:true,pressed:true}).waitFor();
    await page.goForward();
    await page.getByRole("button",{name:"Generate",exact:true,pressed:true}).waitFor();
    assert.deepEqual(failures, ["503 /api/v1/tenants/" + tenant + "/cases"]);
  } finally {
    await desktop.close();
  }

  for (const [subject, allowed] of [
    ["browser-viewer", ["Alerts", "Cases", "Events", "Assets", "Vulnerabilities", "Behavior"]],
    ["browser-delegate", ["Events"]],
  ]) {
    const page = await browser.newPage({ extraHTTPHeaders: headers(subject), viewport: { width: 320, height: 800 } });
    try {
      let auditRequests = 0;
      page.on("request", (request) => { if (request.url().includes("/compliance/audit/")) auditRequests++; });
      await page.goto(origin + "/?tenant=" + tenant + "&evidence=audit&id=00000000-0000-4000-8000-000000000001");
      const nav = page.getByRole("navigation", { name: "Analyst tools" });
      await nav.waitFor();
      assert.deepEqual(await nav.getByRole("button").allTextContents(), allowed);
      await page.getByRole("alert").filter({ hasText: "Your workspace role cannot open this evidence link." }).waitFor();
      assert.equal(await page.getByRole("region", { name: "Investigation details" }).count(), 0);
      assert.equal(auditRequests, 0);
      await page.getByRole("button", { name: "Dismiss", exact: true }).click();
      assert.equal(await page.getByRole("alert").count(), 0);
    } finally {
      await page.context().close();
    }
  }
  console.log(browser.browserType().name() + " console page sweep passed: 15 sections at desktop and mobile widths, keyboard entry and evidence pivots, viewer and delegated navigation, scoped evidence links, schedule editor at 320px, and recovery after a failed request");
}
