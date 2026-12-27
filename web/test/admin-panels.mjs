import { checkHitTargets, selectTheme } from "./theme.mjs";
import assert from "node:assert/strict";

export async function testAdminPanels(page) {
  const click=name=>page.getByRole("button",{name,exact:true}).click();
  let theme;
  const check=async label=>{
    await checkHitTargets(page, theme+" "+label,".soc-content");
    const bad=await page.evaluate(()=>[...document.querySelectorAll("html,.admin-split,.connector-layout,.record-pane,.studio-layout,.connections,.settings")].filter(el=>el.clientWidth&&el.scrollWidth>el.clientWidth+2).map(el=>el.className||"page"));
    assert.deepEqual(bad,[],label+": "+bad);
    if(process.env.OMNITRIX_SCREEN_DIR)await page.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+theme+"-"+label+".png"});
  };
  for (theme of ["dark", "light"]) for (const width of [1366, 320]) {
    await page.setViewportSize({width,height:850});
    await selectTheme(page, theme);
    await click("Setup");
    await click("Team roles");
    const search=page.getByLabel("Search team");
    await search.fill("missing-user");
    await page.getByText("No matching members").waitFor();
    await search.fill("");
    await check("team"+width);
    await click("Connector setup");
    await page.getByLabel("Source name",{exact:true}).waitFor();
    await check("registration"+width);
    await click("Connectors");
    await click("Manage connectors");
    await click("Source inventory");
    await page.getByLabel("Find a registered source").waitFor();
    await check("management"+width);
    if(width>1100){
      assert(await page.locator(".connector-studio").evaluate(el=>{
        const list=el.firstElementChild.getBoundingClientRect();
        const panel=el.lastElementChild.getBoundingClientRect();
        return list.right<=panel.left && panel.top<list.bottom;
      }),"Management must sit beside the connection list");
      await page.locator(".connection-row").first().click();
      assert.ok(await page.getByLabel("Find a registered source").inputValue());
      await click("Expand details");
      await check("expanded"+width);
      await click("Show list");
    }
    await click("← Live connections");
    await page.getByRole("button",{name:"Manage connectors"}).waitFor();
  }
  console.log("Team search, registration, management, source pivot, expand and close passed");
}
