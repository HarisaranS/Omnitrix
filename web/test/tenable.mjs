import assert from "node:assert/strict";

// Requires psql and the isolated application-role test database used by flow.mjs.
export async function testTenable({browser,tenant,url,secret,connectors=false}) {
  assert.match(tenant,/^blue-[0-9a-f]+$/);
  const {PGHOST, PGPORT, PGDATABASE, OMNITRIX_TEST_DATABASE} = process.env;
  assert(PGHOST?.startsWith("/") && PGPORT && PGDATABASE);
  assert.equal(OMNITRIX_TEST_DATABASE,
    `postgresql://omnitrix_app@/${PGDATABASE}?host=${PGHOST}&port=${PGPORT}&sslmode=disable`);
  const {execFileSync}=await import("node:child_process");
  execFileSync("psql",["-X","-v","ON_ERROR_STOP=1"],{env:{...process.env,PGUSER:"omnitrix_app"},input:`
  begin;
  select set_config('omnitrix.tenant','${tenant}',true);
  insert into omnitrix.assets(tenant,hostname,owner_name,criticality) values('${tenant}','server.example.test','Ops','critical');
  insert into omnitrix.tenable_assets(tenant,external_id,fqdn) values('${tenant}',gen_random_uuid(),'unmatched.example.test');
  insert into omnitrix.tenable_schedule(tenant,minutes,status,failures,next_run) values('${tenant}',60,'failed',2,now()+interval '2 minutes');
  commit;`});

  for(const [subject,width] of [[connectors?"browser-reviewer":"browser-viewer",1366],["browser-analyst",320]]){
    const page=await browser.newPage({extraHTTPHeaders:{"X-Omnitrix-Subject":subject,"X-Omnitrix-Proxy-Secret":secret},viewport:{width,height:900}});
    page.setDefaultTimeout(7000);
    await page.goto(url+"/?tenant="+tenant+"&page="+(connectors?"connectors":"vulnerabilities"));
    const click=name=>page.getByRole("button",{name,exact:true}).click();
    const tenableTab=connectors?"Tenable":"Tenable sync";
    await click(tenableTab);
    await page.getByText("Retry scheduled",{exact:true}).waitFor();
    await page.getByText("unmatched.example.test",{exact:true}).waitFor();
    if(width===1366){
      assert.equal(await page.getByText("Resolve asset").count(),0);
      await page.close();
      continue;
    }
    await click("Resolve asset");
    if(connectors)await page.getByRole("region",{name:"Resolve Tenable asset",exact:true}).waitFor();
    await page.getByLabel("Inventory asset").selectOption({index:1});
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await click("Confirm link");
    await page.getByText("No assets awaiting review.").waitFor();
    await page.reload();await click(tenableTab);await page.getByText("Queued",{exact:true}).waitFor();
    await page.close();
    console.log("Tenable viewer, admin, retry, mobile match and reload passed");
  }
}
