import path from 'node:path';
import { createHash } from 'node:crypto';

export const stableId = (...parts) => createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 24);
const under = (file, directory) => directory === '.' || file.startsWith(`${directory}/`);
const capNames = text => [...new Set([
  [/filesystem|\b(?:read|write|edit|glob)\b|allow-(?:read|write)/i, 'filesystem'],
  [/shell|bash|exec|subprocess/i, 'shell'], [/network|fetch|http|web/i, 'network'],
  [/credential|secret|token/i, 'credentials'], [/environment|\benv\b/i, 'environment'],
  [/database|sql/i, 'database'], [/email|mail/i, 'email'], [/cloud|aws|azure/i, 'cloud']
].filter(([pattern]) => pattern.test(text)).map(([, name]) => name))];

/** Directory ownership is evidence of packaging, never proof of a call or data flow. */
export function analyzeEcosystem(records, permissions) {
  const allSkills = records.filter(record => /^SKILL\.md$/i.test(record.base));
  const skills = allSkills.slice(0, 200).map(record => ({ id: stableId('skill', record.file), file: record.file,
    name: record.file, directory: path.posix.dirname(record.file), capabilities: [], files: [] }));
  const ordered = [...skills].sort((a, b) => b.directory.length - a.directory.length);
  const owner = file => ordered.find(skill => under(file, skill.directory));
  const owners = new Map(records.map(record => [record.file, owner(record.file)]));
  for (const record of records) {
    const skill = owners.get(record.file);
    if (!skill) continue;
    skill.files.push(record.file);
    if (record.isCode) for (const name of record.caps || []) {
      let cap = skill.capabilities.find(cap => cap.name === name);
      if (!cap) { cap = { name, evidence: [] }; skill.capabilities.push(cap); }
      if (cap.evidence.length < 8) cap.evidence.push({ file: record.file, line: 1, detail: 'Source capability detected in this skill directory.' });
    }
  }
  const reviews = permissions.map(grant => {
    const skill = owners.get(grant.file), directory = path.posix.dirname(grant.file);
    const scoped = records.filter(record => record.isCode && (skill ? owners.get(record.file)?.id === skill.id : under(record.file, directory)));
    const observed = [...new Set(scoped.flatMap(record => [...(record.caps || [])]))];
    const declared = capNames(grant.detail);
    const broad = /\*|allow-all|full.access|privileged|shell["']?\s*:\s*true/i.test(grant.detail);
    const unobserved = declared.filter(name => !observed.includes(name));
    return { ...grant, skillId: skill?.id || null, declared, observed, unobserved,
      status: broad ? 'broad_grant' : !scoped.length ? 'unassessed' : unobserved.length ? 'review_unobserved' : declared.length ? 'observed_in_scope' : 'unrecognized_grant',
      recommendation: broad ? 'Replace wildcards with explicit paths, commands and destinations; verify the host enforces them.'
        : !scoped.length ? 'Supply implementation source to assess whether these grants are needed.'
        : unobserved.length ? `Review whether ${unobserved.join(', ')} access is necessary. Static absence is not proof it is unused.`
          : 'Restrict access to the evidenced resources and test the host permission policy.',
      evidence: scoped.slice(0, 8).map(record => ({ file: record.file, line: 1, detail: 'Implementation inspected in the same packaging scope.' })) };
  });
  const interactions = [], findings = [];
  let omitted = Math.max(0, allSkills.length - skills.length);
  for (const source of skills) for (const target of skills) {
    if (source === target) continue;
    const sensitive = source.capabilities.find(cap => ['credentials', 'environment'].includes(cap.name));
    const read = sensitive || source.capabilities.find(cap => ['filesystem', 'database'].includes(cap.name));
    const send = target.capabilities.find(cap => ['network', 'email'].includes(cap.name));
    if (!read || !send) continue;
    if (interactions.length >= 200) { omitted++; continue; }
    const id = stableId('interaction', source.id, target.id, read.name, send.name);
    const evidence = [...read.evidence.slice(0, 2), ...send.evidence.slice(0, 2)];
    interactions.push({ id, sourceSkill: source.id, targetSkill: target.id, sourceCapability: read.name, targetCapability: send.name,
      binding: 'capability_pairing', severity: 'medium', evidence,
      explanation: 'Separate skills in this input expose data access and outbound capabilities. Interaction requires a shared host or orchestrator; no transfer is proven.' });
    findings.push({ ruleId: 'CROSS_SKILL_DATA_EGRESS', title: 'Skills can combine data access and outbound capabilities', severity: 'medium',
      category: 'cross-skill-interaction', source: 'static', confidence: 'low', file: source.file, line: 1,
      evidence: `${source.file} (${read.name}) -> ${target.file} (${send.name})`, interactionId: id,
      description: 'This packaging-level capability pairing may allow an orchestrator to move data between skills. It does not establish that the skills execute together or exchange data.',
      recommendation: 'Separate trust domains, restrict shared state, and require approval before passing sensitive outputs to outbound tools.' });
  }
  return { version: '1.0', skills, leastPrivilege: { reviews, enforced: false }, interactions, findings,
    coverage: { complete: omitted === 0, omitted }, limitations: [
      'Skill ownership uses the nearest SKILL.md directory. Nested skills have separate ownership; external skills and orchestrator configuration are not resolved.',
      'Permission review compares recognized textual grants with local source capabilities. Unobserved grants are review suggestions, not automatically removable permissions.',
      'Cross-skill paths are capability pairings, not proven information flow or confirmed co-installation.',
      ...(omitted ? ['Skill or interaction output limit reached; ecosystem coverage is incomplete.'] : [])] };
}

export function buildCapabilityGraph(report) {
  const nodes = new Map(), edges = new Map(); let omitted = 0;
  const node = (kind, key, label, extra = {}) => {
    const id = stableId(kind, key);
    if (!nodes.has(id)) { if (nodes.size >= 12000) { omitted++; return null; } nodes.set(id, { id, kind, label, ...extra }); }
    return id;
  };
  const edge = (from, to, relation, evidence = []) => {
    if (!from || !to) return;
    const id = stableId(from, to, relation);
    if (!edges.has(id)) { if (edges.size >= 24000) { omitted++; return; } edges.set(id, { id, from, to, relation, evidence: evidence.slice(0, 4) }); }
  };
  const files = new Map();
  const inspected = new Set((report.manifest?.files || []).map(item => item.file));
  const fileNode = file => {
    if (!file || file.startsWith('(')) return null;
    if (!files.has(file)) files.set(file, node(inspected.has(file) ? 'source' : 'external-source', file, file, { file, inspected: inspected.has(file) }));
    return files.get(file);
  };
  for (const file of report.manifest?.files || []) fileNode(file.file);
  const skillIds = new Map();
  for (const skill of report.ecosystem?.skills || []) {
    const id = node('skill', skill.file, skill.name, { file: skill.file }); skillIds.set(skill.id, id);
    for (const file of skill.files) edge(id, fileNode(file), 'contains', [{ file: skill.file, line: 1, detail: 'Nearest skill directory; packaging relationship.' }]);
  }
  for (const server of report.composition?.servers || []) {
    const sid = node('mcp-server', server.id, server.name, { file: server.file }); edge(fileNode(server.file), sid, 'defines', [{ file: server.file, line: server.line, detail: 'Recognized server declaration.' }]);
    for (const tool of server.tools || []) {
      const tid = node('mcp-tool', [server.id, tool.id], tool.name, { file: tool.file || server.file });
      const evidence = [{ file: tool.file || server.file, line: tool.line || server.line, detail: 'Recognized tool registration; capabilities are linked separately.' }];
      edge(sid, tid, 'registers', evidence); edge(fileNode(tool.file || server.file), tid, 'implements', evidence);
      for (const cap of tool.capabilities || []) edge(tid, node('capability', cap.category, cap.category), 'can', cap.evidence);
    }
  }
  for (const cap of report.capabilities || []) for (const ev of cap.evidence || []) edge(fileNode(ev.file), node('capability', cap.name, cap.name), 'can', [ev]);
  for (const pkg of report.dependencyReview?.packages || []) edge(fileNode(pkg.file), node('dependency', [pkg.ecosystem, pkg.name, pkg.version], `${pkg.name}@${pkg.version}`, { package: pkg }), 'inventories', [{ file: pkg.file, line: pkg.line || 1, detail: `${pkg.relationship} package recorded by inventory; runtime use is unproven.` }]);
  for (const grant of report.ecosystem?.leastPrivilege?.reviews || []) edge(fileNode(grant.file), node('permission', [grant.file, grant.detail], grant.detail, { status: grant.status }), 'declares', [{ file: grant.file, line: grant.line, detail: grant.recommendation }]);
  for (const interaction of report.ecosystem?.interactions || []) edge(skillIds.get(interaction.sourceSkill), skillIds.get(interaction.targetSkill), 'potential-data-egress', interaction.evidence);
  for (const f of report.findings || []) {
    const id = node('finding', [f.source, f.ruleId, f.file, f.line, f.evidence], f.title, { severity: f.severity, ruleId: f.ruleId });
    const evidence = [{ file: f.file, line: f.line, detail: f.description }];
    edge(id, fileNode(f.file), 'reported-at', evidence);
    if (f.package) {
      const matched = report.dependencyReview?.packages?.find(pkg => pkg.name === f.package.name && pkg.version === f.package.version);
      const pkg = matched || f.package;
      edge(id, node('dependency', [pkg.ecosystem || 'external', pkg.name, pkg.version], `${pkg.name}@${pkg.version}`, { package: pkg }), 'reports-package-risk', evidence);
    }
  }
  return { version: '1.0', nodes: [...nodes.values()], edges: [...edges.values()], coverage: { complete: omitted === 0, omitted },
    limitations: ['Edges distinguish containment, registration, capability evidence and inventory. They do not imply dependency reachability or proven data flow.', ...(omitted ? ['Graph output was capped.'] : [])] };
}
