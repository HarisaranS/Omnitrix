import assert from "node:assert/strict";
import {selectTheme} from "./theme.mjs";

export async function testClearLayout(page) {
  const original = page.viewportSize();
  const button = name => page.getByRole("button",{name,exact:true});
  const capture = async name => {
    if(process.env.OMNITRIX_SCREEN_DIR) await page.screenshot({path:process.env.OMNITRIX_SCREEN_DIR+"/"+name+".png"});
  };
  for(const [width,height,theme] of [[1440,900,"light"],[1150,790,"dark"],[760,390,"light"],[320,740,"dark"]]){
    await page.setViewportSize({width,height});
    await selectTheme(page,theme);
    const trigger=page.locator(".quick-launch:visible");
    assert.equal(await trigger.count(),1);
    assert.equal(await trigger.evaluate(el=>Boolean(el.closest(".topbar"))),width>1100);
    if(theme==="light") await trigger.click();
    else await page.keyboard.press("Control+k");
    const search=page.getByLabel("Search tools");
    await search.fill("SOC 2");
    await page.locator(".tool-results button").filter({hasText:"Compliance"}).waitFor();
    await search.fill("attack mitre");
    await search.press("ArrowDown");
    await page.locator(".tool-results button:focus").filter({hasText:"Rules"}).waitFor();
    await capture("search-"+width);
    await page.keyboard.press("Enter");
    await button("New rule").click();
    await page.getByLabel("Rule type").selectOption("sequence");
    await button("Add step").click();
    const form=page.locator(".rule-builder");
    assert.equal(await form.locator(".sequence-step").count(),3);
    await button("Remove last step").click();
    if(width>1100) await button("Expand details").click();
    await form.locator(".sequence-step").first().evaluate(el=>el.scrollIntoView({block:"center"}));
    await capture("sequence-"+width);
    const errors=await form.evaluate(el=>{
      const errors=[];
      const fields=[...el.querySelectorAll("legend,input,select,button:not(.rule-choices button),.rule-choices")].filter(n=>n.offsetWidth);
      for(const [i,item] of fields.entries()){
        const a=item.getBoundingClientRect();
        const box=item.closest("fieldset,form").getBoundingClientRect();
        if(a.left<box.left-1||a.right>box.right+1)errors.push(item.outerHTML.slice(0,60));
        for(const other of fields.slice(i+1)){
          const b=other.getBoundingClientRect();
          if(Math.min(a.right,b.right)>Math.max(a.left,b.left)+1 && Math.min(a.bottom,b.bottom)>Math.max(a.top,b.top)+1)
            errors.push([item.outerHTML.slice(0,50),other.outerHTML.slice(0,50)]);
        }
      }
      return errors;
    });
    assert.deepEqual(errors,[],width+" "+JSON.stringify(errors));
    await button("← Rule library").click();
  }
  await page.setViewportSize(original);
  console.log("Tool shortcuts and sequence editor geometry passed");
}
