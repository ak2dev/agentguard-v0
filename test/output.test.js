import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { writeArtifact } from '../src/output.js';
test('artifact writes replace regular reports and leave no temporary files',async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'ag-output-')); t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const target=path.join(root,'reports','scan.json');
  await writeArtifact(target,'first'); await writeArtifact(target,'second');
  assert.equal(await fs.readFile(target,'utf8'),'second');
  assert.deepEqual(await fs.readdir(path.dirname(target)),['scan.json']);
});
test('report writes cannot escape through an output junction or symbolic link',async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'ag-output-link-')); t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const outside=path.join(root,'outside'); await fs.mkdir(outside);
  const link=path.join(root,'reports'); await fs.symlink(outside,link,process.platform==='win32'?'junction':'dir');
  await assert.rejects(writeArtifact(path.join(link,'scan.json'),'unsafe'),/without symbolic links/);
  assert.deepEqual(await fs.readdir(outside),[]);
});
test('an existing linked report is rejected without modifying its target',async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'ag-output-file-link-')); t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const original=path.join(root,'original'); await fs.writeFile(original,'preserve');
  try {await fs.symlink(original,path.join(root,'report.json'),'file');} catch(error){if(error.code==='EPERM'){t.skip('Host does not allow file symlinks');return;}throw error;}
  await assert.rejects(writeArtifact(path.join(root,'report.json'),'unsafe'),/link/);
  assert.equal(await fs.readFile(original,'utf8'),'preserve');
});
test('replacing a hard-linked report does not overwrite its other name',async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'ag-output-hardlink-')); t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const original=path.join(root,'original'), target=path.join(root,'report.json');
  await fs.writeFile(original,'preserve'); await fs.link(original,target);
  await writeArtifact(target,'report');
  assert.equal(await fs.readFile(original,'utf8'),'preserve');
  assert.equal(await fs.readFile(target,'utf8'),'report');
});
