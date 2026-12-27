import { checkHitTargets, selectTheme } from "./theme.mjs";
import assert from "node:assert/strict";

export async function testWorkspaceInspectors(page) {
  const initialViewport = page.viewportSize();
  const button=name=>page.getByRole("button",{name,exact:true});
  const click=name=>button(name).click();
  let theme;
  const check=async name=>{
    const pane=page.locator(".record-pane:visible");
    await pane.waitFor();
    const width=page.viewportSize().width;
    await checkHitTargets(page, theme+" "+name+" "+width,".record-pane:visible");
    if(process.env.OMNITRIX_SCREEN_DIR)await page.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+name+width+".png"});
    assert(await pane.evaluate(el=>{
      const list=el.previousElementSibling;
      const box=el.getBoundingClientRect();
      return document.documentElement.scrollWidth<=innerWidth && el.scrollWidth<=el.clientWidth+2 &&
        (innerWidth>1100?list.getBoundingClientRect().right<=box.left:!list.getClientRects().length);
    }),name+" layout at "+width);
    if(width>1100){await click("Expand details");await click("Show list");}
  };
  for (theme of ["dark", "light"]) for (const width of [1366, 320]) {
    await page.setViewportSize({width,height:890});
    await selectTheme(page, theme);
    await click("Dashboards");
    await click("Customize dashboard");
    await check("layout");
    await click("← Dashboard");
    await click("Threat intel");
    await click("Import indicator feed");
    await check("import");
    await page.getByLabel("Feed name",{exact:true}).fill("inspector-fixture");
    const value="test-"+theme+"-"+width+".example";
    await page.getByLabel("Indicator JSON",{exact:true}).fill(JSON.stringify([{kind:"domain",value,confidence:85}]));
    await click("Import indicators");
    await button(value).click();
    await check("indicator");
    await click("Show this feed");
    await button(value).waitFor();
    await click("Vulnerabilities");
    await page.getByRole("group",{name:"Remediation views"}).getByRole("button",{name:"Past due"}).click();
    assert.equal(await page.getByLabel("Queue filter").inputValue(),"overdue");
    await click("Tenable sync");
    await check("tenable");
    await click("← Findings queue");
    assert.equal(await page.getByLabel("Queue filter").inputValue(),"overdue");
  }
  await page.setViewportSize(initialViewport);
  console.log("Dashboard preview, indicator import and inspection, feed pivot, remediation filters and Tenable return passed");
}
