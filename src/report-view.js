import { scoringHtml } from './scoring-view.js';
import { createHash } from 'node:crypto';
import { reportStyles } from './report-style.js';
import { riskColors } from './ui-theme.js';
import { aiDiagnostic, AI_DIAGNOSTIC_FALLBACK } from './ai-diagnostics.js';
import { highestFindingSeverity } from './risk.js';
import { COMPOSITION_NO_SERVER_DETAIL, RISK_BAND_EXPLANATION } from './report-copy.js';
import { ecosystemPanels, GRAPH_SCRIPT, mcpDiscoveryPanel } from './ecosystem-view.js';

const e = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const jsonSafe = value => JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
const location = row => `${row.file || '(repository)'}${row.line ? ':' + row.line : ''}`;
const clamp = value => Math.max(0, Math.min(100, Number(value) || 0));
const n = value => Math.max(0, Number(value) || 0);
const fmt = value => n(value).toLocaleString('en-US');
const plural = (value, singular, multiple = singular + 's') => `${fmt(value)} ${Number(value) === 1 ? singular : multiple}`;
const colors = riskColors;
const color = severity => Object.hasOwn(colors, severity) ? `var(--${severity})` : 'var(--info)';
const iconPaths = {
  shield:'<path d="m12 3 8 3v6c0 5-4 8-8 10-4-2-8-5-8-10V6l8-3Z"/><path d="m8 12 3 3 5-6"/>',
  findings:'<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
  layers:'<path d="m12 3 10 5-10 5L2 8l10-5Zm-9 9 9 5 9-5M3 16l9 5 9-5"/>',
  network:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z"/>',
  runtime:'<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4m6-4v4M9 18v4m6-4v4M2 9h4m-4 6h4m12-6h4m-4 6h4"/><rect x="10" y="10" width="4" height="4" rx=".5"/>',
  coverage:'<path d="M5 21V10m7 11V3m7 18v-7M3 21h18"/>',
  folder:'<path d="M3 7V5a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Zm0 1h18"/>',
  file:'<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z"/><path d="M14 3v6h6"/>',
  download:'<path d="M12 3v12m-4-4 4 4 4-4M4 16v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
  print:'<path d="M7 8V3h10v5M7 17H4a1 1 0 0 1-1-1v-5a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3v5a1 1 0 0 1-1 1h-3"/><path d="M7 14h10v7H7zM17 11h1"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  chevron:'<path d="m6 9 6 6 6-6"/>',
  alert:'<path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3.1l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/>',
  check:'<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  purpose:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3"/>',
  shell:'<path d="m5 6 6 6-6 6m8 0h6"/>',
  credentials:'<circle cx="8" cy="8" r="5"/><path d="m12 12 9 9m-5-5 3-3m0 6 3-3"/>',
  database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',
  email:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 6 9 7 9-7"/>',
  cloud:'<path d="M6 19a5 5 0 1 1 0-10 7 7 0 0 1 13-2 6 6 0 0 1 0 12H6Z"/>',
  environment:'<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="2" fill="currentColor"/><circle cx="16" cy="12" r="2" fill="currentColor"/><circle cx="10" cy="18" r="2" fill="currentColor"/>'
};
const icon = (name, cls = '') => `<svg class="icon ${cls}" viewBox="0 0 24 24" aria-hidden="true">${Object.hasOwn(iconPaths, name) ? iconPaths[name] : iconPaths.layers}</svg>`;
const badge = severity => `<span class="badge ${e(Object.hasOwn(colors, severity) ? severity : 'info')}"><span class="severity-dot"></span>${e(severity)}</span>`;
const empty = (title, description, symbol = 'layers') => `<div class="empty"><span class="empty-icon">${icon(symbol)}</span><h3>${e(title)}</h3><p>${e(description)}</p></div>`;
const table = (headers, rows, title, description) => rows.length ? `<div class="table-wrap"><table><thead><tr>${headers.map(h=>`<th scope="col">${e(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(row=>`<tr>${row.map(cell=>`<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : empty(title, description);

function compositionPanel(report) {
  const composition = report.composition;
  const servers = composition?.servers || [];
  const labels = { complete: 'Recognized bindings analyzed', completed: 'Recognized bindings analyzed', partial: 'Some bindings could not be analyzed', not_applicable: 'No recognized MCP server construct found', not_analyzed: 'Not analyzed' };
  const label = composition ? labels[composition.status] || 'See composition coverage' : 'Not recorded in this report';
  const scopeDetail = composition?.status === 'not_applicable' ? COMPOSITION_NO_SERVER_DETAIL : composition?.scope?.detail;
  const category = value => String(value || '').replaceAll('_', ' ');
  const evidence = rows => (rows || []).map(ev => `<p class="table-note"><span class="mono">${e(location(ev))}</span><br>${e(ev.detail)}${ev.callPath?.length ? `<br>Helper calls: ${ev.callPath.map(call => `<span class="mono">${e(location(call))} → ${e(call.callee)}</span>`).join(' → ')}` : ''}</p>`).join('');
  return `<section class="tabpanel stack" id="composition" role="tabpanel" aria-labelledby="tab-composition" tabindex="0" hidden>
    <div class="section-head"><div><h2>Data transfer paths</h2><p class="subtitle">Read and transfer capabilities within a tool or across tools in one server.</p></div></div>
    <div class="notice">${icon('layers')}<div><strong>${e(label)}</strong>${scopeDetail ? `<p>${e(scopeDetail)}</p>` : ''}<p>These are potential capability paths. Co-occurrence does not establish data flow, reachability, or exfiltration. This check is evaluated separately from prompt injection and single-tool purpose mismatch.</p></div></div>
    ${servers.map(server => {
      const tools = server.tools || [];
      const toolName = id => tools.find(tool => tool.id === id)?.name || id;
      return `<article class="panel stack"><div><h3>${e(server.name)}</h3><p class="meta mono">${e(location(server))}</p><p class="table-note">${e(server.purpose || 'No server purpose was available.')} · Declaration source: ${e(server.purposeSource || 'unavailable')}</p></div>
      ${table(['Data-access tool', 'Egress / write tool', 'Declaration context', 'Analyst policy', 'Source evidence'], (server.combinations || []).map(row => [
        `<strong>${e(toolName(row.sourceTool))}</strong><p class="table-note">${e(category(row.sourceCategory))}</p>`,
        `<strong>${e(toolName(row.targetTool))}</strong><p class="table-note">${e(category(row.targetCategory))}</p>`,
        `<strong>${e(category(row.declarationStatus))}</strong><p class="table-note">${e(row.declarationNote || '')}${row.missingDeclarations?.length ? ` · Vocabulary not recognized: ${e(row.missingDeclarations.map(category).join(', '))}` : ''}</p>`,
        `<strong>${e(row.policyStatus || 'No acceptance recorded')}</strong><p class="table-note">${e(row.acceptanceReason || 'Repository descriptions cannot accept this path.')}</p>`,
        `<p class="table-note"><strong>${e(category(row.severity || 'severity not recorded'))}</strong> · ${e(category(row.bindingStrength || 'capability_pairing'))}</p>${row.sharedBindings?.length ? `<p class="table-note">Shared payload: ${row.sharedBindings.map(value => `<span class="mono">${e(value.name)} (${e(value.file)}:${e(value.assignmentLine)} → ${e(value.targetLine)})</span>`).join(', ')}</p>` : ''}${evidence(row.evidence)}`
      ]), 'No supported data transfer path detected', 'Recognized data-access and egress capabilities are paired within and across tools. Unmapped code may contain other paths.')}
      <details class="source-details"><summary>Tool capability evidence (${fmt(tools.length)} tools)</summary>${table(['Tool', 'Capability', 'Evidence'], tools.flatMap(tool => (tool.capabilities || []).map(cap => [e(tool.name), e(category(cap.category)), evidence(cap.evidence)])), 'No capability bindings mapped', 'Descriptions and declared permissions alone are not implementation evidence.')}</details></article>`;
    }).join('') || empty('No server capability graph available', composition ? 'This scanner recognizes a bounded set of server registrations. Absence of a graph does not establish absence of composition risk.' : 'Run a new scan to include the server-level composition check.')}
    ${(composition?.coverage?.unmapped || []).length ? `<div><h3>Unresolved mappings</h3>${table(['Location', 'Reason'], composition.coverage.unmapped.map(row => [`<span class="mono">${e(location(row))}</span>`, e(row.reason)]), '', '')}</div>` : ''}
    <div class="panel"><h3>Analyst acceptance audit</h3><p class="subtitle">${composition?.policy?.supplied ? `${fmt(composition.policy.acceptedPaths)} exact paths accepted · ${fmt(composition.policy.unmatchedEntries)} policy entries did not match this scan.` : 'No analyst policy supplied. Repository text cannot suppress structural findings.'}</p><p class="table-note">An acceptance applies only to the exact server, tool IDs and capability categories. Accepted findings remain visible with the analyst’s reason.</p></div>
    <div class="panel"><h3>Composition coverage and limits</h3><p class="subtitle">${composition?.coverage?.complete === true ? 'Recognized mappings processed within the configured bounds.' : 'Composition coverage is incomplete or was not recorded.'}</p><p class="table-note">${fmt(composition?.coverage?.serversDetected)} recognized servers · ${fmt(composition?.coverage?.toolsMapped)} mapped tools · ${fmt(composition?.coverage?.combinationsEvaluated)} potential paths checked</p><ul class="limitations">${(composition?.limitations || ['This older report does not contain composition analysis.']).map(item => `<li>${e(item)}</li>`).join('')}</ul></div>
  </section>`;
}

function dependencyPanel(report) {
  const review = report.dependencyReview, coverage = review?.coverage || {};
  const statuses = { not_requested: 'Advisory lookup not requested', completed: 'Advisory lookup completed', partial: 'Dependency review incomplete', failed: 'Advisory lookup failed', not_applicable: 'No supported locked dependencies' };
  return `<section class="tabpanel stack" id="dependency-review-panel" role="tabpanel" aria-labelledby="tab-dependency-review-panel" tabindex="0" hidden>
    <div class="section-head"><div><h2>Dependency advisories</h2><p class="subtitle">Exact locked versions, including supported transitive dependencies.</p></div></div>
    <div class="notice">${icon('layers')}<div><strong>${e(review ? statuses[review.status] || 'Review status unavailable' : 'Not recorded in this report')}</strong><p>Inventory is local. An advisory lookup sends only package names, ecosystems and versions to OSV when requested. No source code or credentials are sent. A database match does not establish exploitability; no match does not prove safety.</p></div></div>
    <p class="subtitle">${fmt(coverage.packagesChecked)} / ${fmt(coverage.uniquePackageVersions)} unique versions checked · ${e(review?.source?.name || 'No database check recorded')}${review?.checkedAt ? ` · ${e(review.checkedAt)}` : ''}</p>
    ${table(['Package', 'Exact version', 'Relationship', 'Source'], (review?.packages || []).map(item => [`<strong>${e(item.name)}</strong><p class="table-note">${e(item.ecosystem)}</p>`, e(item.version), e(item.relationship), `<span class="mono">${e(location(item))}</span>`]), 'No exact package inventory', 'Provide a supported lockfile. Unresolved versions and unsupported ecosystems cannot receive a completed advisory assessment.')}
    ${table(['Advisory', 'Package', 'Priority'], (review?.findings || []).map(item => [e(item.advisoryId), e(`${item.package?.name}@${item.package?.version}`), `${badge(item.severity)}<p class="table-note">${e(item.description)}</p>`]), 'No advisory findings recorded', review?.status === 'completed' ? 'No database matches were returned within the recorded scope. This does not establish safety.' : 'Unrequested or incomplete database checks cannot establish that packages are free of known vulnerabilities.')}
    ${(coverage.issues || []).length ? table(['File', 'Coverage issue'], coverage.issues.map(item => [e(item.file || '(inventory)'), e(item.reason)]), '', '') : ''}
    <div class="panel"><h3>Dependency review limits</h3><ul class="limitations">${(review?.limitations || ['This older report does not include exact-version dependency review.']).map(item => `<li>${e(item)}</li>`).join('')}</ul></div>
  </section>`;
}

const aiStates = {
  not_requested: ['Not requested', 'This assessment does not include a AI Review.'],
  unavailable: ['Unavailable', 'AI Review was requested but could not start. The static findings remain available.'],
  completed: ['Completed', 'AI Reviewed the supplied excerpts. Its conclusions are limited to the recorded review coverage.'],
  partial: ['Partially completed', 'AI Reviewed only part of the intended material. Review its limitations before interpreting the result.'],
  failed: ['Failed', 'AI Review could not finish. The static findings remain available; this status does not indicate a clean AI result.']
};
function aiPanel(report) {
  const ai = report.ai || {}, status = Object.hasOwn(aiStates, ai.status) ? ai.status : 'not_requested';
  const [label, description] = aiStates[status], coverage = ai.coverage || {};
  const diagnostic = ['failed', 'unavailable', 'partial'].includes(status) ? aiDiagnostic(ai.errorCode) || (status !== 'partial' ? AI_DIAGNOSTIC_FALLBACK : null) : null;
  const destination = ai.provider === 'OpenRouter' ? 'OpenRouter and its OpenAI model provider' : ai.provider === 'OpenAI' ? 'OpenAI' : 'the configured AI provider';
  const accepted = report.findings.filter(f => f.source === 'ai');
  const reviews = Array.isArray(ai.staticReviews) ? ai.staticReviews : [];
  const verdicts = { supported: 'Supported', likely_false_positive: 'Likely false positive', uncertain: 'Uncertain' };
  const amount = value => typeof value === 'number' && Number.isFinite(value) ? fmt(value) : '—';
  return `<section class="tabpanel stack" id="ai-review-panel" role="tabpanel" aria-labelledby="tab-ai-review-panel" tabindex="0" hidden>
    <div class="section-head"><div><h2>AI Review</h2><p class="subtitle">An additional assessment of selected source excerpts, with evidence and explicit coverage.</p></div><span class="ai-state ai-${status}">${e(label)}</span></div>
    <div class="notice">${icon(status === 'completed' ? 'check' : 'info')}<div><strong>AI Review ${e(label.toLowerCase())}</strong><p>${e(description)}</p>${diagnostic ? `<p><strong>Next step:</strong> ${e(diagnostic)}</p>` : ''}</div></div>
    ${status === 'not_requested' ? '' : `<dl class="ai-metrics"><div><dt>Source coverage</dt><dd>${amount(coverage.filesReviewed)} <span>of ${amount(coverage.totalFiles)} files</span></dd><dd class="ai-metric-detail">${coverage.complete === true ? 'Recorded coverage complete' : 'Recorded coverage incomplete'} · ${amount(coverage.bytesReviewed)} bytes reviewed</dd></div><div><dt>Review provider</dt><dd class="ai-model">${e(ai.provider || 'Not recorded')}</dd><dd class="ai-metric-detail">${e(ai.model || 'Model not recorded')}</dd></div><div><dt>API usage</dt><dd>${amount(ai.requests)} <span>requests</span></dd><dd class="ai-metric-detail">${amount(ai.usage?.inputTokens)} input / ${amount(ai.usage?.outputTokens)} output tokens · ${amount(ai.durationMs)} ms</dd></div></dl>`}
    <div><h3>Accepted AI findings</h3><p class="subtitle">Only evidence-matched candidates accepted by AgentGuard appear in the scored findings. They are also listed under Security findings with an AI source label.</p></div>
    ${table(['Severity', 'Finding', 'Location'], accepted.map(f => [badge(f.severity), `<strong>${e(f.title)}</strong><p class="table-note">${e(f.description)}</p>`, `<span class="mono">${e(location(f))}</span>`]), 'No accepted AI findings', status === 'not_requested' ? 'AI Review was not requested for this assessment.' : 'No additional evidence-matched findings were accepted. This does not establish safety or complete review coverage.')}
    <div><h3>Advisory review of static findings</h3><p class="subtitle">These verdicts are advisory. They do not remove static findings or lower their score. Independently verify a suggested false positive against the source evidence.</p></div>
    ${table(['Static finding', 'Location', 'AI verdict', 'Reason'], reviews.map(r => [`<span class="mono">${e(r.ruleId)}</span>`, `<span class="mono">${e(location(r))}</span>`, e(Object.hasOwn(verdicts, r.verdict) ? verdicts[r.verdict] : 'Uncertain'), e(r.reason)]), 'No advisory verdicts recorded', 'Only completed, recorded reviews appear here.')}
    <div class="panel"><h3>AI Review limitations</h3><ul class="limitations"><li>Selected source excerpts are sent to ${e(destination)} only when AI Review is requested. Secret redaction is best effort.</li><li>Model output can be incorrect or influenced by the inspected content. Unreviewed files and omitted excerpts may contain additional risks.</li>${(Array.isArray(ai.limitations) ? ai.limitations : []).map(item => `<li>${e(item)}</li>`).join('')}</ul></div>
  </section>`;
}

const SCRIPT = GRAPH_SCRIPT + `
const tabs=Array.from(document.querySelectorAll('[role=tab]'));
function selectTab(tab){tabs.forEach(t=>{const selected=t===tab;t.setAttribute('aria-selected',String(selected));t.tabIndex=selected?0:-1;document.getElementById(t.getAttribute('aria-controls')).hidden=!selected;});}
tabs.forEach((tab,i)=>{tab.addEventListener('click',()=>selectTab(tab));tab.addEventListener('keydown',event=>{let next;if(event.key==='ArrowRight'||event.key==='ArrowDown')next=tabs[(i+1)%tabs.length];if(event.key==='ArrowLeft'||event.key==='ArrowUp')next=tabs[(i+tabs.length-1)%tabs.length];if(event.key==='Home')next=tabs[0];if(event.key==='End')next=tabs[tabs.length-1];if(next){event.preventDefault();selectTab(next);next.focus();}});});
const search=document.getElementById('search'),severity=document.getElementById('severity');
function filter(){let count=0;const query=search.value.trim().toLowerCase();document.querySelectorAll('.finding').forEach(row=>{const show=(!severity.value||row.dataset.severity===severity.value)&&row.textContent.toLowerCase().includes(query);row.hidden=!show;if(show)count++;});document.getElementById('visible-count').textContent=count+' '+(count===1?'finding':'findings');document.getElementById('no-match').hidden=count!==0;}
search.addEventListener('input',filter);severity.addEventListener('change',filter);
const disclosures=Array.from(document.querySelectorAll('.finding')),expandButton=document.getElementById('expand');
function syncExpand(){const expanded=disclosures.length>0&&disclosures.every(row=>row.open);expandButton.dataset.expanded=String(expanded);expandButton.textContent=expanded?'Collapse all':'Expand all';expandButton.disabled=disclosures.length===0;}
expandButton.addEventListener('click',()=>{const expand=!disclosures.every(row=>row.open);disclosures.forEach(row=>row.open=expand);syncExpand();});
disclosures.forEach(row=>row.addEventListener('toggle',syncExpand));syncExpand();
let printState=null;
window.addEventListener('beforeprint',()=>{if(printState)return;printState=Array.from(document.querySelectorAll('details')).map(row=>[row,row.open]);printState.forEach(([row])=>row.open=true);});
window.addEventListener('afterprint',()=>{(printState||[]).forEach(([row,open])=>row.open=open);printState=null;});
document.getElementById('print').addEventListener('click',()=>window.print());
document.getElementById('download').addEventListener('click',()=>{const report=JSON.parse(document.getElementById('report-data').textContent);const blob=new Blob([JSON.stringify(report,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='agentguard-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
`;

export function renderReportHtml(report, { web = false } = {}) {
  const s = report.summary, c = report.coverage;
  const docs = report.scope?.documentation;
  const documentPanel = docs?.filesInspected ? `<section class="panel" aria-label="Document rule coverage"><h2>Document rule coverage</h2><p class="subtitle">${e(docs.status.replaceAll('_', ' '))} · ${fmt(docs.filesInspected)} files</p><p>${e(docs.detail)}</p><p><strong>Checks applied:</strong> ${e(docs.supportedChecks.join(', '))}.</p><p><strong>Not assessed:</strong> semantic interpretation of instructions and data flow inside embedded code.</p><details class="source-details"><summary>Per-document results</summary>${table(['Document', 'Pattern checks', 'Matched rules'], docs.files.map(file => [e(file.file), file.patternChecksComplete ? 'Supported checks processed' : 'Incomplete', e(file.matchedRules.join(', ') || 'None')]), '', '')}</details></section>` : '';
  const scopePanel = report.scope ? `<section class="panel" aria-label="Assessment scope"><h2>Assessment scope</h2><p>${e(report.scope.implementation.detail)}</p><div class="coverage-lines">${[
    ['Configuration', report.scope.configuration.status], ['Implementation', report.scope.implementation.status],
    ['Dependency inventory', report.scope.dependencyInventory.status], ['Advisory lookup', report.scope.advisoryLookup.status],
    ['AI excerpts', report.scope.aiExcerpts.status], ['Runtime workload', report.scope.runtimeWorkload.status]
  ].map(([name, status]) => `<div class="coverage-line"><span>${e(name)}</span><strong>${e(status.replaceAll('_', ' '))}</strong></div>`).join('')}</div>${report.manifest ? `<details class="source-details"><summary>Scan provenance</summary><p>Inspected content SHA-256: <code>${e(report.manifest.inspectedContentSha256)}</code></p><p>Repository commit: <code>${e(report.manifest.repository.resolvedCommit || 'unavailable')}</code></p><p>Scanner source SHA-256: <code>${e(report.manifest.scanner.sourceSha256)}</code></p><p>${e(report.manifest.detail)} Per-file hashes and phase settings are included in the JSON report.</p></details>` : ''}</section>` : '';
  const risk = String(s.risk).toLowerCase(), riskColor = color(risk);
  const severe = ['critical','high'].includes(s.highestFindingSeverity);
  const coverageComplete = report.assessmentCoverage?.complete ?? s.coverageComplete ?? false;
  const runtimeComplete = report.dynamic.status === 'completed';
  const runtimeLabel = String(report.dynamic.status).replaceAll('_',' ');
  const tabs = [
    ['findings','Findings',report.findings.length,'findings'],
    ['capabilities','Capabilities',report.capabilities.length,'layers'],
    ['composition','Data transfer paths',report.composition?.findings?.length ?? null,'layers'],
    ['ecosystem-panel','Skills & permissions',report.ecosystem?.skills?.length ?? null,'layers'],
    ['graph-panel','Capability graph',null,'layers'],
    ['scanners-panel','Scanners',report.unified?.runs?.length ?? null,'findings'],
    ['changes-panel','Version changes',report.riskDiff?.findings?.added?.length ?? null,'coverage'],
    ['ai-review-panel','AI Review',null,'purpose'],
    ['network','Network & packages',null,'network'],
    ['dependency-review-panel','Advisories',report.dependencyReview?.findings?.length ?? null,'layers'],
    ['runtime','Runtime',null,'runtime'],
    ['coverage','Scoring & coverage',null,'coverage']
  ];
  const date = new Date(report.createdAt);
  const dateLabel = Number.isNaN(date.getTime()) ? 'Date unavailable' : date.toLocaleString('en-GB',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'}) + ' UTC';
  const aiStatus = Object.hasOwn(aiStates, report.ai?.status) ? report.ai.status : 'not_requested';
  const aiReviewed = ['completed', 'partial'].includes(aiStatus);
  const phase = ['Static', ...(runtimeComplete ? ['runtime'] : []), ...(aiReviewed ? ['AI'] : [])].join(' + ') + ' analysis';
  const scoreMode = aiReviewed ? (runtimeComplete ? 'COMBINED' : 'STATIC + AI') : (runtimeComplete ? 'STATIC + RUNTIME' : 'STATIC');
  const findings = report.findings.map((f,i)=>`<details class="finding" data-severity="${e(f.severity)}" style="--finding-color:${color(f.severity)}" ${i===0?'open':''}>
    <summary>${badge(f.severity)}<div class="finding-name"><strong>${e(f.title)}</strong><span class="finding-location">${icon('file')}<code>${e(location(f))}</code><span class="separator">·</span><span class="source-label">${e(f.source)} analysis</span></span></div>${icon('chevron','chevron')}</summary>
    <div class="finding-body"><p class="finding-description">${e(f.description)}</p><div class="finding-detail-grid"><div class="code-panel"><div class="code-heading"><span class="file">${e(location(f))}</span><span class="label">EVIDENCE</span></div><pre><code>${e(f.evidence)}</code></pre></div><div class="remediation">${icon('check')}<div><strong>Recommended action</strong><p>${e(f.recommendation)}</p></div></div></div><div class="find-meta"><span class="rule-id">${e(f.ruleId)}</span><span>Category <b>${e(String(f.category).replaceAll('-',' '))}</b></span><span>Confidence <b>${e(f.confidence)}</b></span></div></div>
  </details>`).join('');
  const findingsEmpty = report.findings.length ? empty('No findings match your filters','Try another search term or choose a different severity.','search') : empty('No matching security patterns detected', docs?.filesInspected ? 'No supported document patterns matched. Document semantics and embedded-code data flow were not assessed. Review the document rule coverage before making an installation decision.' : 'Review the capability map and analysis coverage before making an installation decision.','shield');
  const hash = createHash('sha256').update(SCRIPT).digest('base64');
  const csp = `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${e(csp)}"><meta name="color-scheme" content="dark"><title>AgentGuard · ${e(report.metadata.name)}</title><style>${reportStyles}</style></head>
  <body style="--risk:${riskColor}">
  <a class="skip-link" href="#report-sections">Skip to report sections</a>
  <div class="app"><header class="topbar"><div class="brand"><span class="brand-mark">${icon('shield')}</span><span>AgentGuard<span class="brand-dot">.</span></span></div><div class="header-context">AI EXTENSION SECURITY<span class="header-divider"></span><span class="offline"><span class="status-dot"></span>Offline report</span></div><div class="actions">${web ? '<a class="new-scan" href="/">← New scan</a>' : ''}<button type="button" id="print" aria-label="Print report">${icon('print')}<span>Print report</span></button><button type="button" class="primary" id="download">${icon('download')}Export JSON</button></div></header>
  <main class="page"><section class="overview" aria-labelledby="assessment-title"><div class="overview-copy"><p class="eyebrow">${e(phase)} / ${e(({github:'GitHub repository',upload:'Uploaded file',text:'Pasted content'})[report.acquisition.kind] || 'Local project')}</p><h1 id="assessment-title">Security<br>assessment.</h1><div class="project-meta">${icon('folder')}<span class="project-name">${e(report.metadata.name || 'Unnamed extension')}</span></div><div class="date-meta"><span class="state-tag ${coverageComplete?'':'partial'}"><span class="status-dot"></span>${coverageComplete?'Scan complete':'Partial assessment'}</span><time datetime="${e(report.createdAt)}">${e(dateLabel)}</time></div></div>
  <section class="risk-visual" aria-label="Overall risk"><div class="risk-topline"><span>${s.scoreDirection==='higher-is-better'?'Security assurance':'Historical risk score'}</span><span class="risk-mode">${e(scoreMode)}</span></div><div class="risk-orbit"><div class="dial" style="--score:${clamp(s.score)}"><div class="dial-inner"><span class="score">${e(s.score)}</span><span class="score-denominator">out of 100</span><strong class="risk-level">${e(s.band||s.risk)}</strong></div></div></div><div class="risk-context"><div><span>Highest finding severity</span><strong>${e(s.highestFindingSeverity || highestFindingSeverity(report.findings))}</strong></div><div><span>Assessment coverage</span><strong>${coverageComplete?'In scope':'Incomplete'}</strong></div></div></section></section>
  ${scopePanel}
  ${documentPanel}
  ${!coverageComplete ? `<div class="notice">${icon("alert")}<div><strong>Coverage is incomplete</strong><p>Some source, executable entry points, or requested checks could not be assessed. This score reflects the evidence available and unresolved risks; it does not certify security. Review coverage gaps before making an installation decision.</p></div></div>` : ""}<div class="summary-grid"><section class="panel" aria-label="Capability overview"><div class="card-label"><span>Access footprint</span>${icon('layers')}</div><div class="metric-line"><span class="metric">${fmt(report.capabilities.length)}</span><span class="metric-caption">mapped capabilities</span></div><div class="access-details"><span>${icon('shield')}${plural(report.permissions.length,'permission')}</span><span>${icon('network')}${plural(report.endpoints.length,'endpoint')}</span></div></section>
  <section class="panel" aria-label="Finding severity distribution"><div class="card-label"><span>Security findings</span>${icon('findings')}</div><div class="metric-line"><span class="metric">${fmt(s.totalFindings)}</span><span class="metric-caption">across ${plural(s.contributions.length,'evidence group')}</span></div><div class="severity-track" aria-hidden="true">${['critical','high','medium','low','info'].map(k=>`<span class="${k}" style="width:${clamp(n(s.counts[k])/Math.max(1,n(s.totalFindings))*100)}%"></span>`).join('')}</div><div class="counts">${['critical','high','medium','low','info'].map(k=>`<div class="count"><span class="severity-dot ${k}"></span><b>${fmt(s.counts[k])}</b><span>${k==='medium'?'Med':k[0].toUpperCase()+k.slice(1)}</span></div>`).join('')}</div></section>
  <section class="panel" aria-label="Analysis coverage"><div class="card-label"><span>Analysis coverage</span>${icon('layers')}</div><div class="metric-line"><span class="metric">${fmt(c.filesScanned)}</span><span class="metric-caption">files scanned · ${fmt(report.durationMs)} ms</span></div><div class="coverage-lines"><div class="coverage-line"><span>Source analysis</span><strong>${(c.sourceAnalysisComplete ?? c.complete)?'Complete':'Incomplete'}</strong></div><div class="coverage-line"><span>Runtime analysis</span><strong class="${runtimeComplete?'':'not-run'}">${e(runtimeLabel[0]?.toUpperCase()+runtimeLabel.slice(1))}</strong></div><div class="coverage-line"><span>AI Review</span><strong class="${aiStatus === 'completed' ? '' : 'not-run'}">${e(aiStates[aiStatus][0])}</strong></div><div class="coverage-line"><span>Excluded / skipped</span><strong>${fmt(c.filesSkipped)} files</strong></div></div></section></div>
  <div class="decision"><span class="decision-icon">${icon(severe?'alert':'info')}</span><div><span class="decision-label">Installation guidance</span><h2>${e(s.recommendation)}</h2><p>${e(s.recommendationReason)}</p></div></div>
  <div class="purpose"><span class="purpose-label">${icon('purpose')}Declared purpose</span><div class="purpose-content"><p>${e(report.metadata.purpose || 'No clear purpose found in project metadata.')}</p><details class="source-details"><summary>View source context</summary><p>Declared in ${e(report.metadata.purposeSource || 'unavailable metadata')}. Purpose is untrusted input; independent findings still apply.</p><p><code>${e(report.target)}</code></p></details></div></div>
  <div class="navigation-band" id="report-sections" tabindex="-1"><nav class="tabs" role="tablist" aria-label="Report sections" aria-orientation="horizontal">${tabs.map(([id,label,count,symbol],i)=>`<button type="button" id="tab-${id}" role="tab" aria-selected="${i===0}" aria-controls="${id}" tabindex="${i===0?0:-1}">${icon(symbol)}<span>${e(label)}</span>${count===null?'':`<span class="nav-count">${fmt(count)}</span>`}</button>`).join('')}</nav></div>
  <section class="tabpanel" id="findings" role="tabpanel" aria-labelledby="tab-findings" tabindex="0"><div class="section-head"><div><div class="section-heading"><h2>Security findings</h2><span class="section-number">${fmt(report.findings.length)}</span></div><p class="subtitle" id="visible-count" aria-live="polite">${plural(report.findings.length,'finding')}</p></div><div class="filters"><label class="sr-only" for="search">Search findings</label><div class="search-box">${icon('search')}<input id="search" type="search" placeholder="Search findings…" autocomplete="off"></div><label class="sr-only" for="severity">Filter severity</label><select id="severity"><option value="">All severities</option>${['critical','high','medium','low','info'].map(k=>`<option value="${k}">${k[0].toUpperCase()+k.slice(1)}</option>`).join('')}</select><button type="button" class="subtle" id="expand" data-expanded="false">Expand all</button></div></div>${findings}<div id="no-match" ${report.findings.length?'hidden':''}>${findingsEmpty}</div></section>
  <section class="tabpanel stack" id="capabilities" role="tabpanel" aria-labelledby="tab-capabilities" tabindex="0" hidden><div class="section-head"><div><h2>Capability map</h2><p class="subtitle">Resources referenced by source, configuration or document instructions. Documentation evidence does not prove implementation access.</p></div></div><div class="cap-grid">${report.capabilities.map(cap=>`<article class="panel cap-card"><div class="cap-heading"><span class="cap-icon">${icon(cap.name==='filesystem'?'folder':cap.name)}</span><div><h3>${e(cap.name)}</h3><p class="meta">${plural(cap.evidence.length,'evidence location')}</p></div></div>${cap.evidence.slice(0,8).map(ev=>`<div class="evidence"><p>${e(ev.detail)}</p><span class="meta mono">${e(ev.context || "source")} · ${e(location(ev))}</span></div>`).join('')}${cap.evidence.length>8?`<p class="meta">${plural(cap.evidence.length-8,'additional location')} in the JSON report</p>`:''}</article>`).join('') || empty('No capabilities detected','Only recognized code, configuration and document-instruction patterns can be mapped. Review the analysis coverage for limitations.')}</div><div><h2>Requested permissions</h2><p class="subtitle">Explicit access declarations found in configuration and tool metadata.</p></div>${table(['Permission','Details','Location'],report.permissions.map(p=>[e(p.name),e(p.detail),`<span class="mono">${e(location(p))}</span>`]),'No explicit permissions detected','An extension may still have access through its host environment even without a permission declaration.')}</section>
  <section class="tabpanel stack" id="network" role="tabpanel" aria-labelledby="tab-network" tabindex="0" hidden><div class="section-head"><div><h2>Network endpoints</h2><p class="subtitle">Static references found in the project. Reachability and domain reputation are unverified.</p></div></div>${table(['Endpoint','Classification','Location'],report.endpoints.map(p=>[`<span class="mono">${e(p.url)}</span>`,e(String(p.classification).replaceAll('-',' ')),`<span class="mono">${e(location(p))}</span>`]),'No explicit endpoints detected','Dynamically constructed addresses may not appear in the static scan.')}<div><h2>Dependencies</h2><p class="subtitle">Package declarations and source assessments. Packages were not installed or checked against a live advisory database.</p></div>${table(['Package','Version / source','Ecosystem','Assessment','Manifest'],report.dependencies.map(d=>[`<strong>${e(d.name)}</strong>`,`<span class="mono">${e(d.version)}</span>`,e(d.ecosystem),`${badge(d.risk)}<p class="table-note">${e(d.reason)}</p>`,`<span class="mono">${e(d.file)}</span>`]),'No supported dependency manifests found','Only recognized manifest formats are included in this assessment.')}</section>
  <section class="tabpanel stack" id="runtime" role="tabpanel" aria-labelledby="tab-runtime" tabindex="0" hidden><div class="section-head"><div><h2>Runtime analysis</h2><p class="subtitle">Behavior observed inside the restricted Docker sandbox.</p></div></div><div class="notice">${icon(runtimeComplete?'check':'runtime')}<div><strong>${runtimeComplete?'Selected invocation completed':report.dynamic.status==='not_run'?'Runtime analysis has not been run':`Runtime analysis ${e(runtimeLabel)}`}</strong><p>${e(report.dynamic.message || (report.dynamic.status==='not_run'?'This report contains static findings. Request a sandbox run with an explicit entry point to observe runtime behavior.':'Only events from the selected invocation can be observed.'))}</p></div></div><div class="two-col"><div class="panel runtime-panel"><div class="card-label"><span>Static assessment</span>${icon('findings')}</div><div class="metric">${e(report.staticSummary.score)} <span>/ 100</span></div><p>${e(report.staticSummary.band||report.staticSummary.risk)}</p></div><div class="panel runtime-panel"><div class="card-label"><span>Assessment including runtime</span>${icon('runtime')}</div>${runtimeComplete?`<div class="metric">${e(s.score)} <span>/ 100</span></div><p>All recorded findings combined · ${fmt(report.dynamic.durationMs)} ms</p>`:'<div class="unavailable-metric">—</div><p>A completed runtime scan is required to include runtime observations in this assessment.</p>'}</div></div>${mcpDiscoveryPanel(report)}${table(['Event','Observation'],(report.dynamic.observations || []).map(o=>[e(o.type || o.kind),e(typeof o.detail==='string'?o.detail:JSON.stringify(o))]),'No runtime observations recorded','Only events from an executed sandbox invocation appear here.')}<div class="panel"><h3>Runtime coverage limits</h3><ul class="limitations">${(report.dynamic.limitations || []).map(l=>`<li>${e(l)}</li>`).join('')}</ul></div></section>
  <section class="tabpanel stack" id="coverage" role="tabpanel" aria-labelledby="tab-coverage" tabindex="0" hidden><h2>Scoring &amp; coverage</h2><p>${e(s.scoreDirection==='higher-is-better'?RISK_BAND_EXPLANATION:s.formula)}</p>${scoringHtml(s)}<section class="panel"><h3>Assessment limitations</h3><ul class="limitations">${report.limitations.map(l=>`<li>${e(l)}</li>`).join('')}</ul></section><h3>Excluded and skipped files</h3>${table(['File','Reason'],c.skipped.map(row=>[e(row.file),e(row.reason)]),'No omissions recorded','Only supported checks are covered.')}</section>
  ${compositionPanel(report)}${dependencyPanel(report)}${aiPanel(report)}${ecosystemPanels(report)}<footer class="footer"><div><span class="footer-brand">${icon('shield')}AGENTGUARD</span><p>Know the access. Understand the risk.</p></div><div class="footer-meta"><span>Heuristic security assessment · v${e(report.tool.version)}</span><span class="footer-id">Report ${e(report.id)}</span></div></footer></main></div><script type="application/json" id="report-data">${jsonSafe(report)}</script><script>${SCRIPT}</script></body></html>`;
}
