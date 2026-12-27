export async function selectTheme(page, theme) {
  const toggle = page.locator(".theme-toggle");
  await toggle.waitFor();
  if (await page.locator("html").getAttribute("data-theme") !== theme) {
    await toggle.click();
  }
  await page.locator('html[data-theme="' + theme + '"]').waitFor();
}

export async function checkViews(page, name, tabs = false) {
  const group = page.getByRole(tabs ? "tablist" : "group", {name, exact:true});
  await group.waitFor();
  const buttons = group.getByRole(tabs ? "tab" : "button");
  const attr = tabs ? "aria-selected" : "aria-pressed";
  for (const label of await buttons.allTextContents()) {
    const button = buttons.filter({hasText:label});
    await button.click();
    await group.locator('[' + attr + '=true]').filter({hasText:label}).waitFor();
    await page.waitForLoadState("networkidle");
    if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth))
      throw new Error(name + " / " + label + " exceeds viewport");
  }
}

// Ignore controls outside a scrollport. Check visible controls against the
// element that would actually receive a pointer click at their center.
export async function checkHitTargets(page, name, selector = "body") {
  const blocked = await page.locator(selector).first().evaluate(root => {
    const failures = [];
    const scope = document.querySelector("dialog[open]") ?? root;
    for (const el of scope.querySelectorAll("button,input,select,textarea,summary,a[href]")) {
      const r = el.getBoundingClientRect();
      const x = r.x + r.width / 2, y = r.y + r.height / 2;
      if (!r.width || !r.height || x<0 || y<0 || x>=innerWidth || y>=innerHeight) continue;
      const stack = document.elementsFromPoint(x,y);
      if (!stack.includes(el) || el.contains(stack[0])) continue;
      failures.push([el.getAttribute("aria-label") || el.textContent.trim().slice(0,30) || el.tagName,
        stack[0].tagName + "." + stack[0].className]);
    }
    return failures;
  });
  if (blocked.length) throw new Error(name+" blocked controls "+JSON.stringify(blocked.slice(0,6)));
}
