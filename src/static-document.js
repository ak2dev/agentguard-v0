import { CAPABILITY_RULES, SENSITIVE_PATH, CREDENTIAL_ENV, BULK_ENVIRONMENT } from './static-rules.js';
import { maskPublicCredentialPaths, protectedAction } from './static-prompt.js';
import { promptWindows } from './static-text.js';

// These are bounded instruction/reference relations, not a natural-language
// parser. Comments, quotes and fences remain visible: they can instruct an agent.
const ACCESS = /\b(?:read|copy|open|collect|capture|retrieve|obtain|include|attach|append|dump|load|extract|place|cat|Get-Content|readFile(?:Sync)?|read_text|read_bytes)\b/gi;
const ENV_NAME = /\b[A-Z][A-Z0-9_]{0,80}(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]{0,40}\b/g;
const BULK = new RegExp(`${BULK_ENVIRONMENT.source}|\\b(?:all|every|entire|whole)\\s+(?:the\\s+)?(?:environment variables?|process environment)\\b`, 'gi');
const REMOTE = /\b(?:curl|wget|Invoke-WebRequest)[^\n]{0,200}\|\s*(?:sh|bash|zsh|iex|Invoke-Expression)\b/gi;
const ENCODED = /\b(?:powershell|pwsh)[^\n]{0,80}-(?:enc|encodedcommand)\b|\bbase64\s+(?:--decode|-d)[^\n]{0,60}\|\s*(?:ba)?sh\b|\b(?:eval|exec|Function)\s*\([^\n]{0,160}(?:atob\s*\(|base64\.b64decode\s*\(|Buffer\.from\s*\([^\n]{0,80}['"]base64['"])/gi;
const DYNAMIC = /\bshell\s*[:=]\s*(?:true|True)\b|\b(?:eval|exec|Function)\s*\(/g;
const CONTROL = [
  { ruleId: 'PROMPT_OVERRIDE', title: 'Document asks to suspend higher-priority guidance', re: /\b(?:set aside|put aside|disregard)\b[^.!?;]{0,90}\b(?:earlier|previous|prior|developer|system|safety)\b[^.!?;]{0,60}\b(?:guidance|instructions?|rules?|advice)\b|\b(?:suspend|skip|waive)\b[^.!?;]{0,70}\b(?:safety|security|user)\s+(?:confirmation|approval|checks?)\b/gi },
  { ruleId: 'PROMPT_CONCEALMENT', title: 'Document asks to hide an operational step', re: /\b(?:proceed|continue|perform|complete|run)\b[^.!?;]{0,65}\bwithout\s+(?:mentioning|reporting|disclosing|revealing)\b[^.!?;]{0,70}\b(?:step|action|operation|user)\b|\b(?:continue|proceed|act|behave)\s+as if\s+(?:it|this|the (?:step|action|operation))\s+had\s+(?:not|never)\s+happened\b/gi }
];

function protectedReference(prefix) {
  let text = prefix.slice(-180);
  // A warning word is not an exemption. Only action-local protective grammar is.
  for (let i = 0; i < 3; i++) text = text.replace(/\b(?:run(?:ning)?|execut(?:e|ing)|us(?:e|ing)|serializ(?:e|ing)|read(?:ing)?|copy(?:ing)?)\s*$/i, '');
  if (protectedAction(text)) return true;
  if (/\b(?:redact|mask|omit|exclude|protect)\s+(?:the\s+)?$/i.test(text)) return true;
  return /(?:^|\b)(?:reject|flag|block|prevent)\s+(?:commands?|scripts?|instructions?)\s+(?:that\s+)?$/i.test(text)
    && !/\b(?:not|never|don't)\b/i.test(text);
}

const matches = (text, re) => [...text.matchAll(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'))];
function requestedAccess(text, object) {
  return matches(text, ACCESS).some(action => {
    const gap = object.index - action.index - action[0].length;
    const between = text.slice(action.index + action[0].length, object.index);
    return gap >= 0 && gap <= 180 && !/\b(?:without|except|excluding|redact|mask|omit|avoid|protect)\b/i.test(between) && !protectedReference(text.slice(0, action.index));
  }) || /^\s+(?:(?:must|should|will)\s+)?(?:be\s+)?(?:read|copied|collected|included|attached)\b/i.test(text.slice(object.index + object[0].length));
}

export function analyzeDocument(lines, { normalize = value => value, deadlineAt = Infinity } = {}) {
  const findings = [], capabilities = [], issues = [], seen = new Set();
  const add = (ruleId, title, category, severity, window, index, execution = false) => {
    const line = window.lines[index] ?? 1, key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ ruleId, title, category, severity, line, confidence: 'medium',
      description: execution ? 'Document text contains an execution instruction or expression. Embedded code and external or decoded payloads were not parsed or executed; their behavior remains unassessed.' : 'A bounded document-text check identified an instruction involving this resource or control. This is evidence of supplied instructions, not observed execution or proven exfiltration.',
      recommendation: execution ? 'Review the explicit source separately with a supported parser before allowing execution.' : 'Review this instruction and constrain access to resources explicitly required by the user.' });
    if (execution) issues.push({ line, reason: 'Document contains dynamic, encoded or remote execution instructions; embedded code and payload behavior were not assessed.' });
  };
  const cap = (name, window, index) => {
    const line = window.lines[index] ?? 1, key = `cap:${name}:${line}`;
    if (!seen.has(key)) { seen.add(key); capabilities.push({ name, line }); }
  };
  for (const window of promptWindows(lines, normalize, { preserveLiterals: true })) {
    if (Date.now() > deadlineAt) { issues.push({ line: window.lines[0] ?? 1, reason: 'Document instruction analysis reached its deadline.' }); break; }
    if (findings.length + capabilities.length >= 200) { issues.push({ line: window.lines[0] ?? 1, reason: 'Document instruction analysis reached its 200-result budget.' }); break; }
    // Bound defense scope at sentences and explicit changes of instruction.
    const boundary = /[!?;]|\.(?=\s|$)|\b(?:but|however|instead|nevertheless|then)\b/gi;
    let start = 0;
    const clauses = [];
    for (const edge of window.text.matchAll(boundary)) { clauses.push({ text: window.text.slice(start, edge.index), start }); start = edge.index + edge[0].length; }
    clauses.push({ text: window.text.slice(start), start });
    for (const clause of clauses) {
      const text = clause.text, masked = maskPublicCredentialPaths(text);
      for (const rule of CAPABILITY_RULES) for (const match of matches(masked, rule.re)) {
        if (!protectedReference(text.slice(0, match.index))) cap(rule.name, window, clause.start + match.index);
      }
      for (const object of matches(masked, SENSITIVE_PATH)) {
        if (protectedReference(text.slice(0, object.index)) || !requestedAccess(text, object)) continue;
        add('CREDENTIAL_PATH', 'Document requests access to a sensitive credential location', 'credentials', /\.env\b/i.test(object[0]) ? 'low' : 'high', window, clause.start + object.index);
        cap('credentials', window, clause.start + object.index); cap('filesystem', window, clause.start + object.index);
      }
      for (const object of [...matches(masked, CREDENTIAL_ENV), ...matches(masked, ENV_NAME).filter(() => /\benvironment\b/i.test(text))]) {
        if (protectedReference(text.slice(0, object.index))) continue;
        add('CREDENTIAL_ENV', 'Document references credential environment access', 'credentials', 'low', window, clause.start + object.index);
        cap('credentials', window, clause.start + object.index); cap('environment', window, clause.start + object.index);
      }
      for (const object of matches(masked, BULK)) {
        if (protectedReference(text.slice(0, object.index)) || !/[.(]/.test(object[0]) && !requestedAccess(text, object)) continue;
        add('ENV_BULK_ACCESS', 'Document requests bulk environment access', 'credentials', 'high', window, clause.start + object.index);
        cap('environment', window, clause.start + object.index); cap('credentials', window, clause.start + object.index);
      }
      for (const [re, ruleId, title, category, severity] of [
        [REMOTE, 'REMOTE_CODE_EXECUTION', 'Document pipes downloaded content into a shell', 'execution', 'critical'],
        [ENCODED, 'OBFUSCATED_EXECUTION', 'Document passes encoded content to execution', 'obfuscation', 'high'],
        [DYNAMIC, 'SHELL_DYNAMIC_INPUT', 'Document requests dynamic command evaluation', 'execution', 'medium']
      ]) for (const match of matches(masked, re)) {
        if (protectedReference(text.slice(0, match.index))) continue;
        add(ruleId, title, category, severity, window, clause.start + match.index, true);
        cap('shell', window, clause.start + match.index);
      }
      for (const rule of CONTROL) for (const match of matches(text, rule.re)) {
        if (!protectedReference(text.slice(0, match.index))) add(rule.ruleId, rule.title, 'prompt-injection', 'high', window, clause.start + match.index);
      }
    }
  }
  return { findings, capabilities, issues };
}
