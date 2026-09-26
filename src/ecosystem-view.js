const e = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const table = (headers, rows) => rows.length ? `<div class="table-wrap"><table><thead><tr>${headers.map(h => `<th scope="col">${e(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(row => `<tr>${row.map(cell => `<td>${e(cell)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : '<p class="subtitle">No entries recorded.</p>';
const section = (id, title, body) => `<section class="tabpanel stack" id="${id}" role="tabpanel" aria-labelledby="tab-${id}" tabindex="0" hidden><h2>${title}</h2>${body}</section>`;

export function mcpDiscoveryPanel(report) {
  const discovery = report.dynamic?.mcpDiscovery;
  return discovery ? `<div class="panel"><h3>MCP tool discovery: ${e(discovery.status)}</h3><p>Protocol ${e(discovery.protocolVersion)} · ${discovery.tools.length} advertised tools · no tool calls. Names are untrusted target metadata.</p>${table(['Advertised tool'], discovery.tools.map(tool => [tool.name]))}</div>` : '';
}

export function ecosystemPanels(report) {
  const ecosystem = report.ecosystem, graph = report.capabilityGraph, unified = report.unified, diff = report.riskDiff;
  const skillName = id => ecosystem?.skills.find(skill => skill.id === id)?.name || id;
  return section('ecosystem-panel', 'Skills and least privilege', `
    <p class="subtitle">Review permissions and interactions across skills packaged in this scan. Permission suggestions require host validation.</p>
    <h3>Skills and observed capabilities</h3>${table(['Skill', 'Source files', 'Capabilities'], (ecosystem?.skills || []).map(skill => [skill.name, skill.files.length, skill.capabilities.map(cap => cap.name).join(', ')]))}
    <h3>Least-privilege review</h3>${table(['Declaration', 'Review', 'Observed in scope', 'Action'], (ecosystem?.leastPrivilege?.reviews || []).map(row => [`${row.file}:${row.line} — ${row.detail}`, row.status.replaceAll('_', ' '), row.observed.join(', '), row.recommendation]))}
    <h3>Potential cross-skill paths</h3>${table(['Data access', 'Outbound skill', 'Evidence'], (ecosystem?.interactions || []).map(row => [`${skillName(row.sourceSkill)} (${row.sourceCapability})`, `${skillName(row.targetSkill)} (${row.targetCapability})`, row.evidence.map(ev => `${ev.file}:${ev.line}`).join(' → ')]))}
    <ul class="limitations">${(ecosystem?.limitations || ['Run a new scan to include ecosystem analysis.']).map(item => `<li>${e(item)}</li>`).join('')}</ul>`)
    + section('graph-panel', 'Explainable capability graph', `
    <p class="subtitle">${graph?.nodes.length || 0} nodes · ${graph?.edges.length || 0} evidence links. Select a node to inspect its relationships.</p>
    <p>Contains = packaging; implements/registers = recognized MCP mapping; can = capability evidence; inventories = recorded package; potential-data-egress = a capability pairing.</p>
    <label for="graph-search">Find a skill, server, tool, file, package or finding</label><input id="graph-search" type="search" placeholder="Filter nodes by name or kind" maxlength="200">
    <label for="graph-node">Graph node (first 200 matches)</label><select id="graph-node"></select><p id="graph-count" class="subtitle" role="status"></p>
    <svg id="graph-diagram" viewBox="0 0 800 310" role="img" aria-label="Selected node and up to six connected nodes" style="width:100%;max-height:310px"></svg>
    <div id="graph-evidence" class="panel" aria-live="polite"></div>
    <ul class="limitations">${(graph?.limitations || ['Run a new scan to build the graph.']).map(item => `<li>${e(item)}</li>`).join('')}</ul>`)
    + section('scanners-panel', 'Unified scanner results', `
    <p class="subtitle">${e(unified?.status || 'not recorded')} · ${unified?.findings.length || 0} imported findings · ${unified?.duplicates || 0} exact duplicates merged.</p>
    ${table(['Report', 'Scanner', 'Import status', 'Findings'], (unified?.runs || []).map(row => [row.name, `${row.scanner} ${row.scannerVersion || ''}`, row.status, row.findings]))}
    <p>Imported findings appear in Findings, contribute to the combined score, and retain scanner provenance in JSON and SARIF. Upload reports with a new scan or use <code>--import-report</code>.</p>
    <ul class="limitations">${[...(unified?.coverage.issues || []), ...(unified?.limitations || [])].map(item => `<li>${e(item)}</li>`).join('')}</ul>`)
    + section('changes-panel', 'Risk change between versions', diff?.status === 'compared' ? `
    <p class="subtitle">Baseline: ${e(diff.baseline.target)} · ${e(diff.baseline.createdAt)}</p>
    <div class="panel"><h3>Score ${diff.score.before} → ${diff.score.after} (${diff.score.change===null?'methodologies differ':`${diff.score.change > 0 ? '+' : ''}${diff.score.change}`})</h3><p>${diff.comparable ? 'Assessment settings are comparable within the recorded scope.' : 'Comparison is limited by coverage or changed settings.'}</p></div>
    <ul class="limitations">${diff.reasons.map(item => `<li>${e(item)}</li>`).join('')}</ul>
    <h3>New findings (${diff.findings.added.length})</h3>${table(['Severity', 'Finding', 'Location'], diff.findings.added.map(row => [row.severity, row.title, `${row.file}:${row.line}`]))}
    <h3>Changed severity (${diff.findings.changed.length})</h3>${table(['Finding', 'Before', 'After'], diff.findings.changed.map(row => [row.after.title, row.before.severity, row.after.severity]))}
    <h3>No longer reported (${diff.findings.removed.length})</h3><p>${e(diff.findings.removedMeaning)}</p>${table(['Severity', 'Finding', 'Location'], diff.findings.removed.map(row => [row.severity, row.title, `${row.file}:${row.line}`]))}
    <h3>Capability, permission and package changes</h3>${table(['Type', 'Change', 'Item'], ['capabilities', 'permissions', 'dependencies'].flatMap(type => ['added', 'removed'].flatMap(change => diff[type][change].map(row => [type, change, `${row.name}${row.version ? '@' + row.version : ''}${row.detail ? ': ' + row.detail : ''}`]))))}
    <p>${diff.findings.unchanged} unchanged findings.</p>` : '<p>Attach an earlier AgentGuard JSON report when starting a scan, or use <code>--baseline previous.json</code>. The comparison records new findings, severity changes, capabilities, grants and locked package versions.</p>');
}

export const GRAPH_SCRIPT = `
const graphData=JSON.parse(document.getElementById('report-data').textContent).capabilityGraph;
if(graphData){
 const search=document.getElementById('graph-search'), select=document.getElementById('graph-node'), output=document.getElementById('graph-evidence'), svg=document.getElementById('graph-diagram');
 const nodes=new Map(graphData.nodes.map(n=>[n.id,n]));
 function draw(){
  output.replaceChildren();svg.replaceChildren();const node=nodes.get(select.value);if(!node)return;
  const links=graphData.edges.filter(edge=>edge.from===node.id||edge.to===node.id);
  const heading=document.createElement('h3');heading.textContent=node.kind+': '+node.label;output.append(heading);
  const count=document.createElement('p');count.textContent=links.length+' relationships. Diagram shows up to six; evidence lists the first 50.';output.append(count);
  for(const link of links.slice(0,50)){const p=document.createElement('p');p.textContent=(nodes.get(link.from)?.label||'?')+' → '+link.relation+' → '+(nodes.get(link.to)?.label||'?')+' | '+link.evidence.map(ev=>(ev.file||'')+':'+(ev.line||1)+' '+ev.detail).join('; ');output.append(p);}
  const ns='http://www.w3.org/2000/svg';
  function shape(tag,attrs,label){const el=document.createElementNS(ns,tag);for(const [k,v]of Object.entries(attrs))el.setAttribute(k,v);if(label!==undefined)el.textContent=label;svg.append(el);return el;}
  function box(n,x,y){shape('rect',{x,y,width:220,height:48,rx:8,fill:'#252729',stroke:'#fb923c'});shape('text',{x:x+10,y:y+19,fill:'#fb923c','font-size':11},n.kind);const label=shape('text',{x:x+10,y:y+37,fill:'#f3f0eb','font-size':12},n.label.length>29?n.label.slice(0,28)+'…':n.label);const title=document.createElementNS(ns,'title');title.textContent=n.label;label.append(title);}
  links.slice(0,6).forEach((link,i)=>{const left=i<3,x=left?10:570,y=20+(i%3)*100;shape('line',{x1:left?230:570,y1:y+24,x2:left?290:510,y2:155,stroke:'#858585','stroke-width':1.5});const other=nodes.get(link.from===node.id?link.to:link.from);if(other)box(other,x,y);shape('text',{x:left?12:572,y:y+66,fill:'#c0bdb7','font-size':11},(link.from===node.id?'out: ':'in: ')+link.relation);});box(node,290,131);
 }
 function filter(){select.replaceChildren();const q=search.value.toLowerCase();const matches=graphData.nodes.filter(n=>(n.kind+' '+n.label).toLowerCase().includes(q));for(const n of matches.slice(0,200)){const option=document.createElement('option');option.value=n.id;option.textContent=n.kind+': '+n.label;select.append(option);}document.getElementById('graph-count').textContent=matches.length+' matching nodes';draw();}
 search.addEventListener('input',filter);select.addEventListener('change',draw);filter();
}
`;
