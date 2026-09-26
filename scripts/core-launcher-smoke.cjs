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
    const limits=await (await fetch('http://127.0.0.1:8000/api/upload-limits',{headers})).json();
    assert.equal(limits.maxFileBytes,32*1024*1024);
    assert.equal(limits.maxTotalBytes,256*1024*1024);
    assert.equal(limits.maxFiles,25000);
    await page.getByText('Uploads: 256 MiB total',{exact:false}).waitFor();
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
    assert.equal(report.scoring.scoringVersion,'2.0.0');
    assert.equal(report.scoring.scoreDirection,'higher-is-better');
    assert.equal(report.scoring.calibration.assessmentConfidencePercent,null);
    assert.ok(report.scoring.score<100 && report.scoring.scanCoverage.percent<100);
    await page.getByRole('button',{name:'Refresh',exact:true}).click();
    const row=page.getByRole('row').filter({hasText:id.slice(0,8)});
    await row.getByRole('button',{name:'View report ↗',exact:true}).click();
    await page.getByRole('heading',{name:'Security assurance',exact:true}).waitFor();
    await page.getByRole('region',{name:'Security assurance',exact:true}).scrollIntoViewIfNeeded();
    await page.screenshot({path:'work/core-scoring-card.png'});
    await page.getByText('Why this score?',{exact:true}).click();
    await page.getByRole('cell',{name:'secrets.scope',exact:true}).waitFor();
    await page.screenshot({path:'work/core-scoring-desktop.png',fullPage:true});
    await page.setViewportSize({width:390,height:844});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false);
    await page.screenshot({path:'work/core-scoring-mobile.png',fullPage:true});
    await page.setViewportSize({width:1440,height:1000});
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await page.getByLabel('Access token',{exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    console.log('Launcher smoke passed: sign-in, threat snapshot, worker scoring v2, coverage, assurance ledger, desktop/mobile layout and sign-out.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
