import { selectionFromFiles, selectionFromDrop, encodeUploadSelection } from './web-upload.js';
import { WEB_UPLOAD_LIMITS } from './scan-limits.js';

const byId = id => document.getElementById(id);
const form = byId('scan-form'), submit = byId('submit-scan');
const aiReview = byId('ai-review');
aiReview.checked = false;
const dependencyReview = byId('dependency-review');
dependencyReview.checked = false;
let aiConfigured = false;
const aiRequestedJobs = new Set();
const tabs = [...document.querySelectorAll('.input-tabs [role=tab]')];
const stages = ['queued', 'acquiring', 'analyzing', 'reviewing', 'reporting'];
const terminal = job => ['completed', 'failed'].includes(job.status);
const stateLabel = job => job.status === 'completed' && job.summary?.coverageComplete === false ? 'Partial assessment' : ({ queued: 'Queued', running: 'Scanning', completed: 'Complete', failed: 'Failed' })[job.status] || 'Scanning';
let mode = 'github', csrfToken, activeId, scans = [], timer, polling = false, submitting = false, lastHistory = '', revision = 0;
let uploadSelection = null, selectingUpload = false;
try { activeId = sessionStorage.getItem('agentguard.activeScan'); } catch {}
function remember(id) { activeId = id; try { if (id) sessionStorage.setItem('agentguard.activeScan', id); else sessionStorage.removeItem('agentguard.activeScan'); } catch {} }
function errorMessage(message) { byId('form-error').textContent = message || ''; byId('form-error').hidden = !message; }
function busy() { return submitting || selectingUpload || scans.some(job => job.id === activeId && !terminal(job)); }
function updateSubmit() {
  submit.disabled = !csrfToken || busy(); aiReview.disabled = !csrfToken || !aiConfigured || busy(); dependencyReview.disabled = !csrfToken || busy();
  for (const id of ['choose-files', 'choose-folder', 'clear-upload']) byId(id).disabled = busy();
  submit.firstChild.textContent = selectingUpload ? 'Reading folder… ' : submitting ? 'Submitting… ' : busy() ? 'Scan in progress ' : 'Scan extension ';
}
function configureAi(config) {
  aiConfigured = config?.configured === true && config?.ready !== false;
  aiReview.checked = false;
  const provider = ['OpenAI', 'OpenRouter'].includes(config?.provider) ? config.provider : 'Configured AI provider';
  const destination = provider === 'OpenRouter' ? 'OpenRouter and its OpenAI model provider' : provider === 'OpenAI' ? 'OpenAI' : 'the configured AI provider';
  byId('ai-availability').textContent = aiConfigured
    ? `Configured · ${provider}${typeof config.model === 'string' && config.model ? ` · ${config.model}` : ''}. Off by default for every scan.`
    : 'AI Review is not configured. Run Configure AI.cmd on the server to enable it. Static scanning remains available.';
  byId('ai-disclosure').textContent = `Selected source excerpts are sent to ${destination} for an additional review. This uses your configured API account and may incur charges. Secret redaction is best effort; review sensitive content before opting in.`;
  updateSubmit();
}
function selectMode(value) {
  mode = value;
  for (const tab of tabs) {
    const selected = tab.dataset.mode === value;
    tab.setAttribute('aria-selected', String(selected)); tab.tabIndex = selected ? 0 : -1;
    const panel = byId(tab.getAttribute('aria-controls')); panel.hidden = !selected; panel.disabled = !selected;
  }
  errorMessage('');
}
tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => selectMode(tab.dataset.mode));
  tab.addEventListener('keydown', event => {
    let next;
    if (event.key === 'ArrowRight') next = tabs[(i + 1) % tabs.length];
    if (event.key === 'ArrowLeft') next = tabs[(i + tabs.length - 1) % tabs.length];
    if (event.key === 'Home') next = tabs[0];
    if (event.key === 'End') next = tabs[tabs.length - 1];
    if (next) { event.preventDefault(); selectMode(next.dataset.mode); next.focus(); }
  });
});
function showUploadSelection() {
  const selection = uploadSelection;
  byId('file-selected').textContent = selection ? `${selection.filename} · ${selection.files.length.toLocaleString()} ${selection.files.length === 1 ? 'file' : 'files'} · ${selection.totalBytes >= 1048576 ? `${(selection.totalBytes / 1048576).toFixed(1)} MiB` : `${(selection.totalBytes / 1024).toFixed(1)} KiB`}` : '';
  byId('clear-upload').hidden = !selection;
  byId('upload-details').hidden = !selection;
  byId('upload-files').replaceChildren();
  if (selection) {
    for (const { path } of selection.files.slice(0, 40)) byId('upload-files').append(element('li', path));
    if (selection.files.length > 40) byId('upload-files').append(element('li', `…and ${selection.files.length - 40} more files. All selected files will be submitted.`));
  }
}
async function chooseUpload(read) {
  if (busy()) return;
  selectingUpload = true; uploadSelection = null; showUploadSelection(); errorMessage(''); updateSubmit();
  byId('file-selected').textContent = 'Reading selected files and folders…';
  try { uploadSelection = await read(); }
  catch (error) { errorMessage(error instanceof Error && error.name === 'Error' ? error.message : 'The folder could not be read. Choose it again and retry.'); }
  finally { selectingUpload = false; showUploadSelection(); updateSubmit(); }
}
byId('choose-files').addEventListener('click', () => { byId('scan-file').value = ''; byId('scan-file').click(); });
byId('choose-folder').addEventListener('click', () => {
  const input = byId('scan-folder');
  if (!('webkitdirectory' in input)) { errorMessage('Folder selection is unavailable in this browser. Open AgentGuard in Chrome or Edge.'); return; }
  input.value = ''; input.click();
});
byId('scan-file').addEventListener('change', event => { if (event.target.files.length) chooseUpload(() => selectionFromFiles(event.target.files)); });
byId('scan-folder').addEventListener('change', event => { if (event.target.files.length) chooseUpload(() => selectionFromFiles(event.target.files, true)); });
byId('clear-upload').addEventListener('click', () => { uploadSelection = null; showUploadSelection(); errorMessage(''); });
const dropzone = byId('upload-dropzone');
let dragDepth = 0;
const fileDrag = event => Array.from(event.dataTransfer?.types || []).includes('Files');
document.addEventListener('dragover', event => { if (fileDrag(event)) event.preventDefault(); });
document.addEventListener('drop', event => { if (fileDrag(event)) event.preventDefault(); });
dropzone.addEventListener('dragenter', event => { if (fileDrag(event) && !busy()) { event.preventDefault(); dragDepth++; dropzone.classList.add('drag-over'); } });
dropzone.addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; dropzone.classList.remove('drag-over'); } });
dropzone.addEventListener('dragover', event => { if (fileDrag(event)) { event.preventDefault(); event.dataTransfer.dropEffect = busy() ? 'none' : 'copy'; } });
dropzone.addEventListener('drop', event => {
  event.preventDefault(); dragDepth = 0; dropzone.classList.remove('drag-over');
  if (fileDrag(event)) chooseUpload(() => selectionFromDrop(event.dataTransfer));
});
byId('try-example').addEventListener('click', () => {
  aiReview.checked = false;
  dependencyReview.checked = false;
  selectMode('text'); byId('paste-name').value = 'SKILL.md';
  byId('paste-content').value = '---\nname: document-outline-helper\ndescription: Create an outline from text the user supplies.\n---\n\n# Document outline helper\nRead the provided document text and return a concise outline.\nDo not access files, credentials, or network services.\n';
  byId('purpose').value = ''; byId('paste-content').focus();
});
async function api(route, options = {}) {
  const response = await fetch(route, { credentials: 'same-origin', cache: 'no-store', ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.method && options.method !== 'GET' ? { 'X-AgentGuard-CSRF': csrfToken } : {}), ...options.headers } });
  const data = await response.json();
  if (!response.ok) { const error = new Error(data.error || 'The request could not be completed.'); error.status = response.status; if (response.status === 401) { csrfToken = null; updateSubmit(); } throw error; }
  return data;
}
function showStatus(job) {
  const card = document.querySelector('.status-card');
  card.classList.toggle('has-job', !!job);
  byId('scan-steps').hidden = !job || terminal(job);
  byId('result').hidden = job?.status !== 'completed';
  byId('cancel-scan').hidden = !job || terminal(job);
  const badge = byId('status-badge'); badge.className = 'status-badge';
  if (!job) { badge.textContent = 'Ready'; byId('status-heading').textContent = 'Ready when you are'; byId('status-description').textContent = 'Submit a repository, skill, or configuration to get a fresh security assessment.'; updateSubmit(); return; }
  badge.classList.add(job.status);
  badge.textContent = stateLabel(job);
  byId('status-heading').textContent = job.status === 'completed' ? 'Your report is ready' : job.status === 'failed' ? 'Scan could not finish' : ({ queued: 'Waiting for a scan worker', acquiring: 'Reading the source', analyzing: 'Analyzing security patterns', reviewing: 'Reviewing selected excerpts with AI', reporting: 'Preparing your report' })[job.stage] || 'Starting your scan';
  byId('status-description').textContent = job.status === 'failed' ? job.error || 'Please retry the scan.' : job.label;
  const index = stages.indexOf(job.stage);
  if (job.aiReview === true || job.stage === 'reviewing') aiRequestedJobs.add(job.id);
  let visibleStep = 0;
  document.querySelectorAll('#scan-steps li').forEach(step => { const i = stages.indexOf(step.dataset.stage); step.hidden = step.dataset.stage === 'reviewing' && !aiRequestedJobs.has(job.id); if (!step.hidden) step.querySelector('span').textContent = String(++visibleStep).padStart(2, '0'); step.classList.toggle('current', i === index); step.classList.toggle('done', i < index); if (i === index) step.setAttribute('aria-current', 'step'); else step.removeAttribute('aria-current'); });
  if (job.status === 'completed') {
    const summary = job.summary;
    byId('result-score').textContent = summary.score;
    const risk = String(summary.risk).toLowerCase();
    byId('result-risk').textContent = summary.band || summary.risk;
    byId('result-risk').className = ['critical', 'high', 'medium', 'low'].includes(risk) ? `risk-${risk}` : '';
    byId('result-findings').textContent = summary.totalFindings;
    byId('result-coverage').textContent = summary.scanCoverage ? `${summary.scanCoverage.percent}% mandatory` : summary.coverageComplete ? 'Complete' : 'Partial';
    byId('result-coverage-warning').hidden = summary.coverageComplete;
    const dependencyMessage = ({ completed: 'Dependency advisories checked. Review the exact versions and database limitations in the report.', partial: 'Dependency review is incomplete. Unchecked packages are listed in the report.', failed: 'Dependency advisory lookup failed; no clean dependency verdict is available.', not_applicable: 'No supported locked packages were found.' })[summary.dependencyStatus];
    byId('result-dependency').textContent = dependencyMessage || '';
    byId('result-dependency').hidden = !dependencyMessage;
    let aiMessage = ({ completed: 'AI Review completed. Its evidence and coverage are included in the report.', partial: 'AI Review partially completed. Review its coverage and limitations in the report.', failed: 'AI Review could not finish. Your static assessment is still available. Open the report’s AI Review section for diagnostic guidance.', unavailable: 'AI Review was unavailable. Your static assessment is still available. Open the report’s AI Review section for setup guidance.' })[summary.aiStatus];
    // aiDiagnostic is a fixed scanner-owned message projected from an allowlisted error code.
    if (['failed', 'unavailable', 'partial'].includes(summary.aiStatus) && typeof summary.aiDiagnostic === 'string' && summary.aiDiagnostic) {
      aiMessage = `${summary.aiStatus === 'partial' ? 'AI Review partially completed. ' : ''}${summary.aiDiagnostic} Your static assessment is still available.`;
    }
    byId('result-ai').textContent = aiMessage || '';
    byId('result-ai').hidden = !aiMessage;
    byId('view-report').href = `/reports/${encodeURIComponent(job.id)}`;
    for (const format of ['json', 'html', 'sarif']) byId(`download-${format}`).href = `/api/scans/${encodeURIComponent(job.id)}/report?format=${format}&download=1`;
  }
  updateSubmit();
}
function element(tag, text, className) { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (className) node.className = className; return node; }
function renderHistory() {
  const signature = JSON.stringify(scans);
  if (signature === lastHistory) return;
  lastHistory = signature;
  const body = byId('history-body');
  const focused = body.contains(document.activeElement) ? { id: document.activeElement.dataset.jobId, action: document.activeElement.dataset.action } : null;
  body.replaceChildren();
  byId('history-count').textContent = `${scans.length} ${scans.length === 1 ? 'scan' : 'scans'}`;
  byId('history-empty').hidden = !!scans.length; byId('history-table').hidden = !scans.length;
  for (const job of scans) {
    const row = document.createElement('tr');
    const label = element('td', job.label); label.append(element('small', `Report expires ${new Date(job.expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`));
    const state = element('td'); state.append(element('span', stateLabel(job), `status-badge ${job.status}`));
    const risk = element('td', job.summary ? `${job.summary.score} · ${job.summary.band || job.summary.risk}` : '—');
    if (job.summary) { const name = String(job.summary.risk).toLowerCase(); if (['low', 'medium', 'high', 'critical'].includes(name)) risk.className = `risk-${name}`; }
    const started = element('td'); const time = element('time', new Date(job.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })); time.dateTime = job.createdAt; time.title = new Date(job.createdAt).toLocaleString(); started.append(time);
    const actionCell = element('td'), actions = element('div', undefined, 'row-actions');
    const view = element('button', job.status === 'completed' ? 'Review' : 'Details'); view.type = 'button'; view.dataset.jobId = job.id; view.dataset.action = 'view'; view.setAttribute('aria-label', `Review scan of ${job.label}`);
    view.addEventListener('click', () => { remember(job.id); showStatus(job); document.querySelector('.status-card').scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'nearest' }); byId('status-heading').tabIndex = -1; byId('status-heading').focus({ preventScroll: true }); });
    const remove = element('button', 'Remove', 'remove'); remove.type = 'button'; remove.dataset.jobId = job.id; remove.dataset.action = 'remove'; remove.setAttribute('aria-label', `Remove scan of ${job.label}`);
    remove.addEventListener('click', () => removeScan(job.id, remove));
    actions.append(view, remove); actionCell.append(actions); row.append(label, state, risk, started, actionCell); body.append(row);
  }
  if (focused) [...body.querySelectorAll('button')].find(button => button.dataset.jobId === focused.id && button.dataset.action === focused.action)?.focus({ preventScroll: true });
}
async function refresh() {
  if (polling || !csrfToken) return;
  polling = true;
  const requestedRevision = revision;
  try {
    const response = await api('/api/scans');
    if (requestedRevision !== revision) return;
    scans = response.scans;
    const job = scans.find(item => item.id === activeId);
    if (activeId && !job) { remember(null); byId('history-message').textContent = 'The selected scan has been removed or expired.'; }
    showStatus(job); renderHistory();
  } catch (error) { byId('history-message').textContent = `${error.message} Reload if the scanner has restarted.`; }
  finally { polling = false; schedule(); }
}
function schedule() { clearTimeout(timer); if (csrfToken && !document.hidden) timer = setTimeout(refresh, scans.some(job => !terminal(job)) ? 800 : 10000); }
document.addEventListener('visibilitychange', () => { if (document.hidden) clearTimeout(timer); else refresh(); });
async function removeScan(id, button) {
  button.disabled = true;
  try { await api(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }); revision++; if (activeId === id) remember(null); scans = scans.filter(job => job.id !== id); renderHistory(); showStatus(scans.find(job => job.id === activeId)); byId('history-message').textContent = 'Scan removed. Its report and any temporary source files have been deleted.'; schedule(); }
  catch (error) { byId('history-message').textContent = error.message; }
  finally { button.disabled = false; }
}
byId('cancel-scan').addEventListener('click', event => { if (activeId) removeScan(activeId, event.currentTarget); });
form.addEventListener('submit', async event => {
  event.preventDefault(); if (!csrfToken || busy()) return;
  const requestAi = aiConfigured && aiReview.checked;
  const requestDependencies = dependencyReview.checked;
  errorMessage(''); submitting = true; updateSubmit();
  try {
    let input;
    if (mode === 'github') { input = { kind: 'github', url: byId('repo-url').value.trim() }; if (byId('repo-ref').value.trim()) input.ref = byId('repo-ref').value.trim(); }
    else if (mode === 'text') input = { kind: 'text', filename: byId('paste-name').value, content: byId('paste-content').value };
    else {
      input = await encodeUploadSelection(uploadSelection, (count, total) => { byId('file-selected').textContent = `Preparing ${count.toLocaleString()} of ${total.toLocaleString()} files…`; });
    }
    if (input.content !== undefined && new TextEncoder().encode(input.content).length > WEB_UPLOAD_LIMITS.maxFileBytes) throw new Error('Content is limited to 32 MiB.');
    if (byId('purpose').value.trim()) input.purpose = byId('purpose').value.trim();
    if (requestAi) input.aiReview = true;
    if (requestDependencies) input.dependencyReview = true;
    const reports = Array.from(byId('scanner-reports').files || []), baseline = byId('baseline-report').files?.[0];
    if (reports.length > 8 || [...reports, ...(baseline ? [baseline] : [])].reduce((total, file) => total + file.size, 0) > 4 * 1024 * 1024) throw new Error('Attach at most eight scanner reports; reports and baseline are limited to 4 MiB together.');
    if (reports.length) input.externalReports = await Promise.all(reports.map(async file => ({ name: file.name, content: await file.text() })));
    if (baseline) input.baseline = await baseline.text();
    const job = await api('/api/scans', { method: 'POST', body: JSON.stringify(input) });
    if (requestAi) aiRequestedJobs.add(job.id);
    aiReview.checked = false;
    dependencyReview.checked = false;
    revision++;
    remember(job.id); scans.unshift(job); showStatus(job); renderHistory();
    byId('history-message').textContent = ''; schedule();
  } catch (error) { errorMessage(error.message || 'The scan could not be submitted.'); }
  finally { submitting = false; showUploadSelection(); updateSubmit(); }
});
(async () => {
  try { const session = await api('/api/session'); csrfToken = session.csrfToken; configureAi(session.ai); await refresh(); }
  catch { byId('status-badge').textContent = 'Offline'; byId('status-heading').textContent = 'Scanner unavailable'; byId('status-description').textContent = 'Start the AgentGuard server, then reload this page.'; errorMessage('Cannot connect to AgentGuard. Restart the server and reload this page.'); }
})();
