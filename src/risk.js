/** Public scoring entry point. No legacy penalty model is used for new scans. */
import { assessSecurity } from './scoring-model.js';
export const highestFindingSeverity=findings=>['critical','high','medium','low','info'].find(level=>findings?.some(row=>row.severity===level))||'none';
export function scoreFindings(findings,{complete=false,dynamicStatus='not_run',...context}={}){
  // Findings without scoped evidence cannot earn assurance points.
  return assessSecurity({runs:[],...context,findings,requestedComplete:complete,dynamicStatus});
}
