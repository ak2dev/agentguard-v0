// Start scripts/start-core.ps1 -NoBrowser first; use an isolated browser profile.
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {createRequire}=require('node:module');
const load=createRequire(process.env.AGENTGUARD_PLAYWRIGHT_PACKAGE||path.resolve('dashboard/package.json'));
const {chromium}=load('playwright');
(async()=>{
  const python=path.resolve('.venv/Scripts/python.exe');
  const {token}=JSON.parse(execFileSync(python,['scripts/local-core.py','prepare'],{encoding:'utf8',windowsHide:true}));
  const initial=JSON.parse(fs.readFileSync('.agentguard-core/launcher/running.json','utf8'));
  execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File','scripts/start-core.ps1','-NoBrowser'],{windowsHide:true,timeout:30000});
  assert.equal(JSON.parse(fs.readFileSync('.agentguard-core/launcher/running.json','utf8')).supervisor,initial.supervisor);
  const browser=await chromium.launch({headless:true,channel:'msedge'});
  try{
    const page=await browser.newPage();
    const errors=[], urls=[];
    page.on('pageerror',error=>errors.push(error.message));
    page.on('request',request=>urls.push(request.url()));
    await page.goto('http://127.0.0.1:8000/#access_token='+encodeURIComponent(token));
    await page.getByRole('heading',{name:'Every artifact. Every decision.'}).waitFor();
    await page.getByRole('option',{name:'My AgentGuard workspace',exact:true}).waitFor({state:'attached'});
    assert.equal(new URL(page.url()).hash,'');
    assert.equal(urls.some(url=>url.includes(token)),false);
    assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
    const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
    const database=await (await fetch('http://127.0.0.1:8000/api/threat-database',{headers})).json();
    assert.ok(['current','stale','missing','invalid'].includes(database.status));
    await page.getByRole('heading',{name:'Threat database',exact:true}).waitFor();
    if(database.snapshot_id){
      await page.getByText('Database identity',{exact:true}).click();
      await page.getByText(database.snapshot_id,{exact:true}).waitFor();
    }
    await page.setViewportSize({width:390,height:844});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false);
    await page.screenshot({path:'work/core-threat-dashboard-mobile.png',fullPage:true});
    await page.setViewportSize({width:1440,height:1000});
    await page.screenshot({path:'work/core-threat-dashboard.png',fullPage:true});
    const projects=await (await fetch('http://127.0.0.1:8000/api/projects',{headers})).json();
    const queued=await fetch(`http://127.0.0.1:8000/api/projects/${projects[0].id}/scans`,{method:'POST',headers,body:JSON.stringify({
      kind:'skill',options:{analyzers:['agentguard']},files:[{path:'SKILL.md',content_base64:Buffer.from('---\nname: launcher-test\ndescription: Summarize supplied text\n---\nSummarize the document.').toString('base64')}]
    })});
    assert.equal(queued.status,202,await queued.clone().text());
    const {id}=await queued.json();
    let report;
    for(let attempt=0;attempt<40;attempt++){
      const response=await fetch(`http://127.0.0.1:8000/api/scans/${id}/report`,{headers});
      if(response.ok){report=await response.json();break;}
      await new Promise(resolve=>setTimeout(resolve,250));
    }
    assert.equal(report?.status,'completed');
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await page.getByLabel('Access token',{exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    console.log('Launcher smoke passed: one instance, sign-in, clean URL, no persistent browser token, threat snapshot visible, mobile layout, worker scan and sign-out.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
