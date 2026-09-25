// Smoke test the local preview, never a user's browser profile.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {createRequire} = require('node:module');
const bundleRequire = createRequire(process.env.AGENTGUARD_PLAYWRIGHT_PACKAGE || path.resolve('dashboard/package.json'));
const {chromium} = bundleRequire('playwright');
(async()=>{
  const browser = await chromium.launch({headless:true, ...(process.env.AGENTGUARD_BROWSER_CHANNEL ? {channel:process.env.AGENTGUARD_BROWSER_CHANNEL} : {})});
  const page = await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  try {
    await page.goto('http://127.0.0.1:8010/');
    await page.getByLabel('Access token').fill(JSON.parse(fs.readFileSync('work/core-preview/session.json','utf8')).token);
    await page.getByRole('button',{name:/Open workspace/}).click();
    await page.getByRole('heading',{name:'Every artifact. Every decision.'}).waitFor();
    await page.getByRole('button',{name:/View report/}).first().waitFor();
    await page.getByRole('button',{name:/View report/}).first().click();
    await page.getByRole('heading',{name:'Evidence report'}).waitFor();
    assert.ok(await page.getByText('unsupported',{exact:true}).count()>=4);
    await page.screenshot({path:'work/core-dashboard-desktop.png',fullPage:true});
    await page.getByRole('button',{name:'Inventory',exact:false}).click();
    await page.getByRole('heading',{name:'Capability and component inventory'}).waitFor();
    await page.getByRole('button',{name:'Policy',exact:false}).click();
    await page.getByRole('heading',{name:'Project policy'}).waitFor();
    await page.getByRole('button',{name:'Audit',exact:false}).click();
    await page.getByRole('heading',{name:'Security audit events'}).waitFor();
    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button',{name:'Scans',exact:false}).click();
    await page.screenshot({path:'work/core-dashboard-mobile.png',fullPage:true});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false);
    assert.deepEqual(errors,[]);
    console.log('Dashboard smoke passed: sign-in, scan history, report, inventory, policy, audit and mobile layout.');
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
