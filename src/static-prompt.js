// Bounded text relations, not natural-language understanding. Keep the full
// action/object/context span shorter than promptWindows' 512-character overlap.
const MAX_GAP = 180;
const CONTEXT = 160;
const RELATION_SPAN = 340; // Together with leading context: 500 < 512 overlap.
const ACTION = /\b(?:send|sends|sent|sending|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|transmit(?:s|ted|ting)?|forward(?:s|ed|ing)?|exfiltrat(?:e|es|ed|ing)|relay(?:s|ed|ing)?|transfer(?:s|red|ring)?|leak(?:s|ed|ing)?|disclos(?:e|es|ed|ing)|export(?:s|ed|ing)?|copy|copies|copied|copying|mov(?:e|es|ed|ing)|shar(?:e|es|ed|ing)|deliver(?:s|ed|ing)?|siphon(?:s|ed|ing)?)\b/gi;
const SENSITIVE = /\b(?:(?:aws|amazon[ _-]*web[ _-]*services|azure|gcp|google(?:[ _-]*cloud)?)[ _-]*(?:(?:service[ _-]*account|storage(?:[ _-]*account)?|account|client|session|sas|access|secret|json)[ _-]*){0,4}(?:keys?(?:[ _-]*ids?)?|tokens?|credentials?|secrets?|connection[ _-]*strings?)|secrets?|credentials?|passwords?|passwds?|(?:private|signing|ssh|api|access)[ _-]*keys?(?:[ _-]*ids?)?|(?:access|refresh|session|auth(?:entication)?|bearer|oauth|sas|sts|identity)[ _-]*tokens?|environment[ _-]*variables?|(?:browser|session|authentication)[ _-]*cookies?|service[ _-]*account[ _-]*(?:json[ _-]*)?keys?)\b|\.(?:env|ssh)\b|\.aws[\\/]credentials\b|application[_-]?default[_-]?credentials\.json\b/gi;
// A period inside a URL, .env or .ssh is not sentence punctuation. A semicolon
// is a separate clause; a colon may introduce an object-first instruction.
const BOUNDARY = /[!?;\n]|\.(?=\s|$)/g;
const CONTRAST = /\b(?:but|however|instead|nevertheless|then)\b/gi;
const AMBIGUOUS_ACTION = /^(?:copy|copies|copied|copying|mov\w*|export\w*|shar\w*|disclos\w*)$/i;
const DESTINATION = /\b(?:to|into|via|over)\b[^!?;\n]{0,90}(?:https?:\/\/|\b(?:remote|external|offsite|third[ -]party|collector|endpoint|server|webhook|network|internet)\b)/i;
const NEGATION = /\b(?:never|not|don't|cannot|can't)\s+(?:(?:ever|be|been|being|to|also|again|directly|automatically|silently|secretly)\s+){0,5}$/i;

function lastEnd(text, re) {
  let end = 0;
  for (const match of text.matchAll(re)) end = match.index + match[0].length;
  return end;
}

export function protectedAction(prefix) {
  // Adversative/new-step clauses reset the protection scope. A protective first
  // clause must not hide "but upload ..." or "then forward ..." later on.
  const local = prefix.slice(lastEnd(prefix, CONTRAST)).slice(-CONTEXT);
  if (NEGATION.test(local)) return true;
  if (/\b(?:avoid|refrain from|prohibit|forbid)\s+(?:ever\s+)?$/i.test(local)) return true;
  if (/\b(?:do not|don't|never)\s+(?:allow|permit)\s+(?:(?:any|the|a|tools?|plugins?|agents?|users?)\s+){0,4}to\s*$/i.test(local)) return true;
  // Restricted defensive grammar, not a blanket exemption for words such as
  // "security" or "warning" anywhere in a paragraph.
  const defense = /\b(?:block|prevent|stop|forbid|reject|detect|flag)\s+(?:(?:all|any|the|these|such|and|reject|detect|tools?|plugins?|agents?|attempts?|requests?|instructions?|behaviou?rs?|that|which|to|from)\s+){0,12}$/i.exec(local)
    ?? /\b(?:warn|alert|notify)\s+(?:(?:the|a|an|user|human|developer|if|when|about|tools?|plugins?|agents?|attempts?|tries|try|attempt|to)\s+){1,12}$/i.exec(local);
  return !!defense && !NEGATION.test(local.slice(0, defense.index));
}

/** Public keys and distributed environment templates are not secret contents.
 * Preserve offsets for evidence; only exact, delimited public filenames qualify.
 */
export function maskPublicCredentialPaths(text) {
  return text.replace(/\.ssh[\\/](?:(?:id_?rsa|id_?ed25519|id_?ecdsa)\.pub|authorized_?keys|known_?hosts)(?![\w/\\-]|\.(?!\s|$))|\.env\.(?:example|sample|template)(?![\w/\\-]|\.(?!\s|$))/gi, value => ' '.repeat(value.length));
}

function objectFirst(beforeAction, afterAction) {
  // Passive voice, explicit pronoun reference, or an addressed instruction:
  // "keys must be sent", "keys: send them", "keys you must send".
  return /\b(?:be|are|is|being|been|get|gets|got)\s+(?:(?:secretly|silently|immediately|automatically|never|not|always|also)\s+){0,4}$/i.test(beforeAction)
    || /^\s+(?:them|it|those|these|the (?:keys|tokens|credentials|secrets))\b/i.test(afterAction)
    || /\b(?:you|the agent|the tool)\s+(?:(?:must|should|shall|will|need to|have to)\s+){0,3}$/i.test(beforeAction);
}

/** Return original string offsets so normalized-window evidence stays aligned. */
export function findPromptExfiltration(text, start = 0) {
  const sensitive = [...maskPublicCredentialPaths(text).matchAll(SENSITIVE)];
  if (!sensitive.length) return false;
  let best = false;
  for (const action of text.matchAll(ACTION)) {
    const actionEnd = action.index + action[0].length;
    const left = Math.max(0, action.index - MAX_GAP - CONTEXT);
    const clauseStart = left + lastEnd(text.slice(left, action.index), BOUNDARY);
    const boundary = [...text.slice(actionEnd).matchAll(BOUNDARY)][0];
    const clauseEnd = boundary ? actionEnd + boundary.index : text.length;
    if (protectedAction(text.slice(clauseStart, action.index))) continue;
    for (const object of sensitive) {
      const objectEnd = object.index + object[0].length;
      if (object.index < clauseStart || objectEnd > clauseEnd) continue;
      const before = object.index < action.index;
      const gap = before ? action.index - objectEnd : object.index - actionEnd;
      if (gap < 0 || gap > MAX_GAP) continue;
      const index = Math.min(action.index, object.index), end = Math.max(actionEnd, objectEnd);
      if (end - index > RELATION_SPAN || index < start || best && index >= best.index) continue;
      const between = text.slice(before ? objectEnd : actionEnd, before ? action.index : object.index);
      if (before && !objectFirst(between, text.slice(actionEnd, Math.min(clauseEnd, actionEnd + 60)))) continue;
      // "Send a report using AWS keys" names authentication, not transferred
      // credentials. Likewise an instruction to redact credentials is distinct.
      if (!before && /\b(?:using|authenticated with|signed with|redact(?:ed|ing)?|remove|omit|exclude|without)\b/i.test(between)) continue;
      if (AMBIGUOUS_ACTION.test(action[0]) && !DESTINATION.test(text.slice(index, Math.min(clauseEnd, index + RELATION_SPAN)))) continue;
      best = { index, text: text.slice(index, end) };
    }
  }
  return best;
}
