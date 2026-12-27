import assert from "node:assert/strict";

export async function testPipeline(page) {
  await page.getByRole("button",{name:"Performance for browser-fixture",exact:true}).click();
  const panel=page.getByRole("region",{name:"Pipeline performance"});
  const periods=panel.getByRole("group",{name:"Select a measurement period"}).getByRole("button");
  await panel.getByRole("heading",{name:"browser-fixture",exact:true}).waitFor();
  await periods.nth(23).waitFor();
  const breakdown=panel.getByRole("region",{name:"Period breakdown"});
  await breakdown.getByText(/2 events in period/).waitFor();
  await periods.first().focus();
  await page.keyboard.press("Enter");
  await breakdown.getByText(/0 events in period/).waitFor();
  await panel.getByRole("combobox",{name:"Measurement"}).selectOption("alert_seconds");
  await panel.getByRole("combobox",{name:"Window"}).selectOption("7d");
  await periods.nth(6).waitFor();
  assert.equal(await periods.count(),7);
  await panel.getByRole("button",{name:"Show all sources"}).click();
  await panel.getByRole("heading",{name:"All sources",exact:true}).waitFor();
  await periods.nth(6).waitFor();
  await page.getByRole("button",{name:"Source health",exact:true}).click();
  console.log("Pipeline performance passed: source trends, empty periods, keyboard selection, metric and range changes");
}
