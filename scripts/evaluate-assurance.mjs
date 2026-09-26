import { readJsonArtifact } from '../src/scanner-import.js';
import { writeArtifact } from '../src/output.js';
import { evaluateAssurance } from '../src/scoring-evaluation.js';
const [source,output]=process.argv.slice(2);
if(!source||!output)throw new Error('Usage: node scripts/evaluate-assurance.mjs independently-audited-holdout.json result.json');
const result=evaluateAssurance(JSON.parse(await readJsonArtifact(source)));
await writeArtifact(output,JSON.stringify(result,null,2)+'\n');
console.log(JSON.stringify({status:result.status,count:result.count,issueRankingAuc:result.issueRankingAuc,probabilityMetrics:result.probabilityMetrics}));
