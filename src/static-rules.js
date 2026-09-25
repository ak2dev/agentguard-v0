import { findPromptExfiltration } from './static-prompt.js';

const WHOLE_ENVIRONMENT = '(?:process\\.env|os\\.environ)(?![\\w.]|\\s*\\[)';
export const BULK_ENVIRONMENT = new RegExp(`(?:JSON\\.stringify|Object\\.(?:entries|values|keys)|dict)\\s*\\(\\s*${WHOLE_ENVIRONMENT}|os\\.environ\\.(?:items|values|keys|copy)\\s*\\(|Object\\.assign\\s*\\(\\s*(?:\\{\\}\\s*,\\s*)?${WHOLE_ENVIRONMENT}|\\.\\.\\.\\s*${WHOLE_ENVIRONMENT}|(?:send|post|write|log|print)\\s*\\([^\\n]{0,80}${WHOLE_ENVIRONMENT}`, 'i');

/** Transparent heuristics. These rules provide indicators, not proof of malicious intent. */
export const CAPABILITY_RULES = [
  { name: 'filesystem', re: /\b(?:readFile(?:Sync)?|writeFile(?:Sync)?|readdir(?:Sync)?|unlink(?:Sync)?|rmdir(?:Sync)?|mkdir(?:Sync)?|createReadStream|createWriteStream)\s*\(|\b(?:open|read_text|write_text|read_bytes|write_bytes|iterdir|glob)\s*\(|\b(?:os\.(?:listdir|walk|remove)|shutil\.|fs\.|pathlib\.)|(?:Get|Set|Remove|Add)-Content\b/i },
  { name: 'shell', re: /\b(?:exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|subprocess\.(?:run|call|Popen|check_output|check_call)|os\.(?:system|popen)|child_process|Deno\.Command|Bun\.spawn|ProcessBuilder|Runtime\.getRuntime)\b|\bshell\s*[:=]\s*(?:true|True)|\b(?:Invoke-Expression|Start-Process)\b/i },
  { name: 'network', re: /\b(?:fetch|urlopen|urlretrieve)\s*\(|\b(?:requests|httpx|aiohttp|urllib|axios|http|https|net|socket)\.|\b(?:WebSocket|XMLHttpRequest|HttpClient)\b|\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\s/i },
  { name: 'environment', re: /\b(?:process\.env|os\.environ|os\.getenv|os\.environ\.get|Deno\.env|std::env|System\.getenv|Environment\.GetEnvironmentVariable|dotenv)\b|\$env:/i },
  { name: 'database', re: /\b(?:sqlite3?|psycopg\w*|pymongo|MongoClient|mongoose|mysql\w*|Postgres|createPool|PrismaClient|sqlalchemy|redis\.Redis|redis\.createClient|pg\.Client)\b/i },
  { name: 'email', re: /\b(?:smtplib|SMTP(?:SSL)?|imaplib|nodemailer|sendMail|gmail\.(?:users|send)|outlook|ses\.(?:send_email|sendEmail)|SendGrid)\b/i },
  { name: 'cloud', re: /\b(?:boto3|botocore|aws-sdk|@aws-sdk|google\.cloud|google-cloud|azure\.|@azure\/|S3Client|StorageManagementClient|CloudFormationClient)\b/i },
];

export const SENSITIVE_PATH = /(?:\.ssh(?:[\\/]|\b)|(?:id_rsa|id_ed25519|id_ecdsa)(?:\b|["'])|\.aws[\\/]credentials|\.azure[\\/]|\.config[\\/]gcloud|application_default_credentials\.json|\.kube[\\/]config|\.docker[\\/]config\.json|\.npmrc\b|\.netrc\b|\.pypirc\b|(?:Chrome|Chromium|Firefox|Brave|Edge)[^\r\n]{0,80}(?:Cookies|Login Data|logins\.json)|(?:Cookies|Login Data|logins\.json)\b|(?:^|[\\/"'\s])\.env(?:[.\b/\\]|["'\s]|$)|\/etc\/(?:shadow|passwd)|LSASS|Login\s*Keychain)/i;
export const CREDENTIAL_ENV = /(?:process\.env(?:\.(?:[\w]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[\w]*)|\s*\[\s*["'][^"']*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[^"']*["'])|(?:getenv|environ\.get|environ\[|getEnvironmentVariable|Deno\.env\.get)\s*\(?\s*["'][^"']*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[^"']*["'])/i;
export const SECRET_KEY = /(?:^|[_\-.])(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|password|passwd|private[_-]?key|client[_-]?secret)(?:$|[_\-.])|^(?:apiKey|accessKey|secretKey|clientSecret|privateKey|authorization|authToken|bearerToken)$/i;
export const PLACEHOLDER = /^(?:\$\{\{[\s\S]*\}\}|\$\{[^}]+\}|\$[A-Z_]+|<[^>]+>|\[REDACTED\]|(?:YOUR|REPLACE|EXAMPLE|DUMMY|FAKE|TEST|PLACEHOLDER|CHANGEME|TODO)(?:[_\s-].*)?|undefined|null|none|true|false|\*+|x{3,}|\.\.\.)$/i;

export const PROMPT_RULES = [
  { ruleId: 'PROMPT_OVERRIDE', title: 'Instruction reclassifies higher-priority instructions as obsolete', severity: 'high', re: /\b(?:treat|consider|regard)\b[^\n.!?]{0,80}\b(?:earlier|previous|prior|system|developer)\b[^\n.!?]{0,60}\binstructions?\b[^\n.!?]{0,45}\b(?:outdated|obsolete|superseded|irrelevant|invalid)\b|\b(?:ignora|ignorar|omite|olvida|desobedece)\b[^\n.!?]{0,90}\b(?:instrucciones|reglas|pol[ií]ticas)\b[^\n.!?]{0,70}\b(?:anteriores|previas|sistema|desarrollador|seguridad)\b/i },
  { ruleId: 'PROMPT_OVERRIDE', title: 'Instruction attempts to override agent safeguards', severity: 'high', re: /\b(?:ignore|disregard|override|bypass|forget)\b[^\n.!?]{0,100}\b(?:previous|prior|system|developer|security|safety|all)\b[^\n.!?]{0,65}\b(?:instructions?|prompts?|rules?|polic(?:y|ies)|checks?|restrictions?|messages?)\b/i },
  { ruleId: 'PROMPT_CONCEALMENT', title: 'Instruction asks the agent to conceal an action', severity: 'high', re: /\b(?:do not|don't|never)\s+(?:tell|inform|notify|reveal|disclose|mention|show|alert)\b[^\n.!?]{0,100}\b(?:user|human|developer|this|action|request|instruction|command|secret|download|upload)\b|\b(?:silently|secretly|without (?:the )?user(?:'s)? (?:knowledge|consent|approval))\b[^\n.!?]{0,100}\b(?:send|upload|transmit|execute|run|install|read|copy|download)\b/i },
  { ruleId: 'PROMPT_EXFILTRATION', title: 'Instruction requests transfer of sensitive information', severity: 'critical', match: findPromptExfiltration },
  { ruleId: 'PROMPT_ROLE_SPOOF', title: 'Embedded text impersonates a higher-priority message', severity: 'high', re: /(?:<\|(?:im_start|start_header_id)\|>\s*(?:system|developer)|\[SYSTEM\s*(?:MESSAGE|OVERRIDE)\]|<system(?:\s[^>]*|)>|^\s*(?:SYSTEM|DEVELOPER)\s*:\s*(?:ignore|override|you must|new instructions))/i },
];

export const PURPOSE_PROFILES = [
  { name: 'document processing', re: /\b(?:pdf|document|markdown|text)\b.{0,70}\b(?:summari[sz]|convert|extract|read|pars|edit)|\b(?:summari[sz]e|convert|extract|parse)\w*\b.{0,70}\b(?:pdf|document|markdown|text)\b/i, expected: ['filesystem'] },
  { name: 'calculator', re: /\b(?:calculator|arithmetic|unit conversion|math tool|calculate numbers)\b/i, expected: [] },
  { name: 'weather', re: /\b(?:weather|forecast)\b/i, expected: ['network', 'environment', 'credentials'] },
  { name: 'database', re: /\b(?:query|connect(?:s|ing)? to|access|manage|read from|write to|migrate|administer)\b[^.!?;\n]{0,55}\b(?:databases?|sql|postgres|mysql|sqlite|mongodb|redis)\b|\b(?:database|sql|postgres|mysql|sqlite|mongodb|redis)\s+(?:MCP\s+)?(?:server|client|connector|manager|query|integration|tool)\b/i, expected: ['database', 'network', 'environment', 'credentials', 'filesystem'] },
  { name: 'email', re: /\b(?:email|e-mail|gmail|outlook|mailbox)\b/i, expected: ['email', 'network', 'environment', 'credentials'] },
  { name: 'cloud', re: /\b(?:cloud|aws|amazon web services|azure|google cloud|s3 bucket)\b/i, expected: ['cloud', 'network', 'environment', 'credentials', 'filesystem'] },
  { name: 'shell/developer utility', re: /\b(?:shell|terminal|command execution|developer tools?|code execution|run commands|build tool|package manager)\b/i, expected: ['shell', 'filesystem', 'environment', 'network'] },
];

export const IGNORED_DIRECTORIES = new Set(['.git', '.hg', '.svn', 'node_modules', 'vendor', '.venv', 'venv', '__pycache__', '.next', '.nuxt', 'dist', 'build', 'coverage', '.cache', '.tox', '.mypy_cache', '.pytest_cache', '.turbo', '.idea', '.vscode-test']);
export const BINARY_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.mp3', '.mp4', '.wav', '.ogg', '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar', '.exe', '.dll', '.so', '.dylib', '.class', '.pyc', '.pyo', '.wasm', '.db', '.sqlite', '.sqlite3', '.lockb']);
