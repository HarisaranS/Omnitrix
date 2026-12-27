import { checkHitTargets, selectTheme } from "./theme.mjs";
import assert from "node:assert/strict";

export async function testInternalViews({browser,origin,secret,caseURL}) {
  const page=await browser.newPage({extraHTTPHeaders:{"X-Omnitrix-Subject":"browser-analyst","X-Omnitrix-Proxy-Secret":secret}});
  const issues=[];
  const button=name=>page.getByRole("button",{name,exact:true});
  const go=name=>page.locator("nav.sections").getByRole("button",{name,exact:true}).click();
  page.on("pageerror",error=>issues.push(error.message));
  let theme;
  const check=async(name,selector)=>{
    const root=page.locator(selector).first();
    await root.waitFor();
    await root.evaluate(el=>{if(el.tagName!=="DIALOG") window.scrollTo(0,el.getBoundingClientRect().top+scrollY-74)});
    const overflow=await root.evaluate(el=>{
      const failures=[];
      if(document.documentElement.scrollWidth>innerWidth) failures.push("page");
      if(el.scrollWidth>el.clientWidth+2) failures.push("panel");
      for(const field of el.querySelectorAll("input:not([type=hidden]),select,textarea,button")){
        const box=field.getBoundingClientRect();
        if(box.width && (box.left< -1 || box.right>innerWidth+1)) failures.push(field.name||field.tagName);
      }
      return failures;
    });
    const width=page.viewportSize().width;
    await checkHitTargets(page, theme+" "+name+" "+width,selector);
    if(overflow.length) issues.push({name,width,overflow});
    if(process.env.OMNITRIX_SCREEN_DIR) await page.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+width+"-"+name+".png"});
  };
  try {
    for (theme of ["dark", "light"]) for (const width of [1366, 320]) {
      await page.setViewportSize({width,height:890});
      page.setDefaultTimeout(8000); await page.goto(origin);
      await page.locator(".cc-activity").waitFor();
      await selectTheme(page, theme);
      await page.keyboard.press("Control+k");
      await check("finder","dialog[open]");
      await page.keyboard.press("Escape");
      await page.locator(".brief-launch").click();
      await check("brief","dialog[open]");
      await page.keyboard.press("Escape");
      await button("Customize dashboard").click();
      await check("layout",".dashboard-editor");
      for(const section of ["Alerts","Cases"]){
        await go(section);
        if(section==="Cases") await button("List").click();
        const score=page.locator(".queue-card .priority-details").first();
        await score.locator("summary").click();
        await check(section+"-priority",".queue-card:has(.priority-details[open])");
        const factors=score.locator(".priority-factors");
        assert(await factors.evaluate(list=>{
          const style=getComputedStyle(list);
          const bounds=list.getBoundingClientRect();
          const card=list.closest(".queue-card").getBoundingClientRect();
          return style.color!==style.backgroundColor && bounds.left>=card.left && bounds.right<=card.right+1;
        }),section+" priority breakdown must fit inside the queue");
        await score.locator("summary").click();
        await button("Filters").click();
        await check(section+"-filters",".filter-bar:has(.filter-fields)");
      }
      await go("Assets");
      await button("New asset").click();
      await check("asset","form:has(input[name=hostname])");
      await go("Threat intel");
      await page.getByText("Import indicator feed",{exact:true}).click();
      await check("import","form:has(input[name=feed])");
      await go("Rules");
      await button("New rule").click();
      await page.getByLabel("Rule title",{exact:true}).fill("Multiple failed sign-ins before success");
      await check("rule",".rule-builder");
      await page.getByLabel("Rule type").selectOption("sequence");
      await button("Add step").click();
      await check("sequence",".rule-builder");
      await go("Automation");
      await button("New playbook").click();
      await button("Add step").click();
      await check("playbook",".soar-builder");
      await go("Events");
      if(await button("Show query").count()) await button("Show query").click();
      await page.locator(".hunt-advanced > summary").click();
      await check("query",".hunt-editor");
      await page.locator(".hunt-save > summary").click();
      await check("save-hunt",".hunt-save");
      await go("Setup");
      await button("Entity aliases").click();
      await button("New entity").click();
      await check("alias","form[aria-label='Entity editor']");
      await go("Compliance");
      await button("Schedules").click();
      await button("New schedule").click();
      await check("schedule","form[aria-label='Compliance schedule editor']");
      await button("Generate").click();
      await button("Generate report").click();
      await page.getByRole("heading",{name:/SOC 2 evidence report/i}).waitFor();
      await check("report",".compliance");
      await page.goto(caseURL);
      const tab=name=>page.getByRole("tab",{name,exact:true}).click();
      for(const [view,sections] of [
        ["Evidence",["Forensic evidence","Closure reports","SOC Copilot"]],
        ["Response actions",["Response playbooks","Investigation tasks","Assignment and handoffs","Slack and Jira"]]
      ]){
        await tab(view);
        for(const title of sections){
          const control=page.locator("summary:visible").filter({hasText:title}).first();
          if(!await control.evaluate(node=>node.parentElement.open)) await control.click();
          if(title==="Investigation tasks") await button("Add task").click();
          if(title==="Forensic evidence") await page.getByLabel("Evidence file").waitFor();
          await check(title.replaceAll(" ","-"),".detail details[open]:visible:has(> summary:text-is('"+title+"'))");
          await control.click();
        }
      }
      await page.locator("#case-status").selectOption("confirmed");
      await page.getByLabel("File a closure report").check();
      await check("disposition",".disposition-editor fieldset");
      await tab("Notes");
      await button("Case discussion").click();
      await check("discussion","dialog[open]");
      await page.keyboard.press("Escape");
    }
    assert.deepEqual(issues,[]);
    console.log("Internal view sweep passed at 1366 and 320 pixels");
  } finally { await page.context().close(); }
}
