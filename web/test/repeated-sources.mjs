import assert from "node:assert/strict";

// Exercise repeat registration through the same form on a disposable workspace.
export async function testRepeatedSources(page) {
  const click = name => page.getByRole("button",{name,exact:true}).click();
  await click("Connectors");
  await click("Manage connectors");
  const source=page.getByLabel("Source name",{exact:true});
  const reference=page.getByLabel("Secret reference",{exact:true});
  const credentials=new Set();
  for(let i=0;i<13;i++){
    const name="site-feed-"+String(i).padStart(2,"0");
    await source.fill(name);
    await reference.fill("secret://fixture/"+name);
    await click("Register connector");
    const result=page.getByRole("region",{name:"New collector token"});
    await result.getByText(new RegExp(name)).waitFor();
    const token=await result.getByLabel("Collector token").inputValue();
    assert(token&&!credentials.has(token),"Expected a separate token for each source");
    credentials.add(token);
    assert.equal(await source.inputValue(),"");
    assert.equal(await reference.inputValue(),"");
    await click("Hide token");
  }
  await click("Source inventory");
  const inventory=page.getByRole("list",{name:"Workspace connectors"});
  const search=page.getByLabel("Find a registered source");
  await search.fill("site-feed-");
  await page.getByRole("button",{name:/Show more sources/}).waitFor();
  assert.equal(await inventory.getByRole("listitem").count(),12);
  await page.getByRole("button",{name:/Show more sources/}).click();
  assert.equal(await inventory.getByRole("listitem").count(),13);
  await search.fill("site-feed-12");
  assert.equal(await inventory.getByRole("listitem").count(),1);
  await inventory.getByRole("button",{name:/^site-feed-12/}).click();
  await click("Edit site-feed-12");
  await page.getByText("Settings for site-feed-12").waitFor();
  assert.equal(await reference.inputValue(),"secret://fixture/site-feed-12");
  console.log("Repeated registration, distinct credentials, reset, inventory paging, search and edit passed");
}
