# AgentGuard web application and API

## Start the application

Run `npm start` (or `node src/web-server.js`) in the project folder, then open
http://127.0.0.1:43188. Windows users can double-click `Start AgentGuard.cmd`.
Node.js 22.18+ (22.x) or 24.11+ is required. Install the locked scanner parsers once with `npm ci --ignore-scripts`. Static scans need no API key and do not install or execute target dependencies.

The server deliberately binds to `127.0.0.1`. It is a local application, not a
public multi-user deployment. The existing command-line scanner still supports
local directories and explicitly configured Docker runtime scans.

To use another port in PowerShell:

```powershell
$env:AGENTGUARD_PORT = '43189'
npm start
```

For a foreground `npm start` session, stop with Ctrl+C. The Windows launcher
runs in the background; use **Stop AgentGuard.cmd** or **Restart AgentGuard.cmd**.
**Enable automatic startup.cmd** installs a shortcut for the current user's
Windows sign-in. See [Windows startup](WINDOWS_STARTUP.md).
Normal shutdown cancels workers and deletes their temporary
directories. An abrupt process kill or power loss can leave temporary files;
there is no persistent report database or recovery mechanism.

## Browser workflow

1. Choose **GitHub**, **Upload files**, or **Paste content**.
2. Submit a public GitHub repository root URL, choose files or a whole folder,
   or paste text. In **Upload files**, click **Choose folder** to select an extracted
   ZIP or local project. You can also drop a folder or files onto the upload box.
   Nested paths are preserved and the selection is scanned as one project.
   GitHub branches or commits and declared purpose are optional.
3. Click **Scan extension**. The displayed stages come from the scanner:
   queued, acquiring, analyzing, and reporting. Fast scans may finish before all
   intermediate stages appear; percentages are not fabricated.
4. Open the completed assessment or download HTML, JSON, and SARIF. Text reports
   are also available through the API.
5. Reopen or remove scans in **Recent scans**. Active scans can be cancelled.

Folder and file selections accept source code and arbitrary file types, up to
25,000 files, 32 MiB per file, and 256 MiB total. The browser includes the files it can
provide; empty folders and filesystem link metadata are not represented. Oversized,
unreadable, ambiguous, or invalid paths reject the whole selection. No client-side
extension filter silently discards files. Unsupported binary artifacts and other
scanner exclusions remain visible as incomplete coverage in the report.
Choose the project's top-level folder to include related modules and configuration.
**Clear selection** removes a pending upload; choosing again replaces it.

ZIP archives are not extracted by the scanner. Extract one locally, then select
its folder in **Upload files**; no CLI is needed. Public GitHub inputs use the
separate bounded repository-download flow. Runtime workloads remain CLI-only and
require an explicit entry point. Local filesystem paths, private GitHub credentials,
and runtime options cannot be submitted through the web API.

Pasted text and the legacy `kind: "file"` API accept up to 32 MiB of UTF-8 text in
`.md`, `.txt`, `.json`, `.jsonc`, `.yaml`, `.yml`, `.toml`, `.ini`, `.conf`, or `.config`.
A single-file scan cannot examine related code that was not supplied.

Every new static report includes `composition`: server/tool capability graphs,
candidate cross-tool paths, declaration checks, findings and separate coverage
limits. The HTML **Cross-tool composition** tab shows the same evidence.
Repository scans can map recognized MCP source registrations. An uploaded skill
or configuration file without implementation code cannot establish a tool
capability graph. No additional API opt-in or AI request is needed for this
local structural check. Incomplete composition mappings make the overall
assessment partial even when all in-scope files were read successfully.

Report schema `1.1` separates `coverage.sourceAnalysisComplete` from
`assessmentCoverage.complete`. The latter is the overall result; its `gates`
identify which required phase is incomplete. A null gate means an optional check
was not requested. Legacy `coverage.complete` retains source-only scope, while
`summary.coverageComplete` remains an alias of the overall result. See
[the coverage contract](REPORT_SCHEMA.md) and [annotated JSON schema](../schemas/report.schema.json).

## Private sessions and retention

`GET /api/session` establishes an opaque HttpOnly, SameSite=Strict cookie and
returns a CSRF token. This cookie and token act as credentials for the local
session; do not share them. Mutating requests also require
`X-AgentGuard-CSRF: <csrfToken>`. No email address or account is required.

Sessions last 8 hours. Reports remain in server memory for 1 hour after a scan
finishes, and are accessible only with their owner's cookie. Repeated visits
do not extend report retention. Restarting the server discards all history.
Sources are deleted before a job becomes completed/failed and after cancellation.
Downloads are independent copies and are not removed when the server deletes a
report. Reports contain metadata and redacted evidence; redaction is heuristic.

## Endpoints

| Method and path | Result |
| --- | --- |
| `GET /health` | Service health, version, and static-analysis mode |
| `GET /api/session` | Session cookie, CSRF token, expiry, and input limits |
| `POST /api/scans` | Enqueue validated input; returns HTTP 202 and a job ID |
| `GET /api/scans` | Current session's scan history |
| `GET /api/scans/{id}` | Scan status and current stage |
| `DELETE /api/scans/{id}` | Cancel/remove an owned scan and its report |
| `GET /api/scans/{id}/report` | Completed JSON assessment |
| `GET /api/scans/{id}/report?format=html&download=1` | Standalone HTML download |
| `GET /api/scans/{id}/report?format=sarif&download=1` | SARIF download |
| `GET /api/scans/{id}/report?format=text&download=1` | Text download |
| `GET /reports/{id}` | Interactive report with a link back to the scanner |

All scan/history/report endpoints require the session cookie. Every scan lookup,
download, and deletion checks ownership. An unknown ID, expired scan, or another
session's ID produces the same 404 response. Pending/failed jobs have no report.

### Submission bodies

```json
{
  "kind": "github",
  "url": "https://github.com/owner/repository",
  "ref": "main",
  "purpose": "Summarize user-supplied documents"
}
```

`ref`, `purpose`, and booleans `aiReview` and `dependencyReview` are optional.
All input kinds also accept `externalReports` (up to eight objects with `name`
and JSON-text `content`) and `baseline` (an earlier AgentGuard report as JSON
text). These attachments share a 4 MiB limit. They are copied into the worker;
they never enable runtime execution or run an external scanner. A malformed
baseline is rejected, and failed scanner imports make assessment coverage
incomplete. See [supported scanner formats](ECOSYSTEM_CAPABILITIES.md).
`dependencyReview: true` explicitly opts this scan into OSV advisory lookups for
exact package names, ecosystems and versions from supported lockfiles. It sends
no source text, registry credentials or authentication headers and needs no key.
Inventory runs locally without this option. Unsupported or missing inventories,
and failures or limits in a requested lookup, make overall coverage incomplete.
See [dependency review](DEPENDENCY_REVIEW.md) for supported formats and budgets.
Neither advisory endpoints, offline snapshots nor composition policies can be
supplied through the web API. The browser checkbox is off for each new scan.

`aiReview` defaults to false;
true explicitly opts this scan into sending selected source excerpts to the
provider shown in `GET /api/session`: OpenAI, or OpenRouter and its OpenAI model provider.
It requires a configured server-side API key. Read [AI setup and privacy](AI_REVIEW.md)
before enabling it. Upload and pasted-text requests support the same boolean.
Only repository root URLs are accepted. Ref
defaults to `HEAD`; use a commit hash for a reproducible input.

```json
{
  "kind": "file",
  "filename": "SKILL.md",
  "content": "# Document helper\nSummarize text supplied by the user."
}
```

Pasted content uses `"kind": "text"` with the same fields. Its filename defaults
to `SKILL.md`. File content is carried as a JSON string, not multipart upload.
Unknown fields are rejected rather than forwarded to the internal scanner.

Folder and multi-file uploads use a byte-preserving bundle:

```json
{
  "kind": "files",
  "filename": "My extracted project",
  "files": [
    { "path": "SKILL.md", "contentBase64": "IyBIZWxwZXI=" },
    { "path": "src/main.js", "contentBase64": "Ly8gSGVscGVy" }
  ]
}
```

`filename` is a display name, not a host path. File paths are relative to the
selected folder, with `/` separators. Canonical base64 preserves bytes, including
non-text artifacts, for the existing scanner's coverage handling. The upload
boundary rejects traversal, absolute paths, Windows device names, duplicate paths
(case-insensitive and Unicode-normalized), and file/directory collisions. It limits
paths to 512 characters, 120 per component, 32 components deep, and 50,000 combined
file/directory entries. The JSON request limit is 448 MiB to allow encoding overhead;
decoded files still have the lower limits above. Session responses expose these
limits under `limits.upload`.

The worker independently revalidates the bundle, creates regular files in a fresh
private temporary directory, and deletes the directory before completion or after
cancellation. Submitted code is never executed. Folder uploads use the same explicit
AI and dependency-review opt-ins as other inputs.

The picker uses [relative paths supplied by the browser](https://developer.mozilla.org/en-US/docs/Web/API/File/webkitRelativePath).
Folder drops [read directory batches until exhausted](https://developer.mozilla.org/en-US/docs/Web/API/FileSystemDirectoryReader/readEntries),
including Chromium's batches of at most 100 entries.

### Node.js example

```javascript
const base = 'http://127.0.0.1:43188';
const sessionResponse = await fetch(`${base}/api/session`);
const { csrfToken } = await sessionResponse.json();
const cookie = sessionResponse.headers.getSetCookie()[0].split(';')[0];
const headers = {
  Cookie: cookie,
  'Content-Type': 'application/json',
  'X-AgentGuard-CSRF': csrfToken
};
const response = await fetch(`${base}/api/scans`, {
  method: 'POST', headers,
  body: JSON.stringify({
    kind: 'text', filename: 'SKILL.md',
    content: '# Outline helper\nCreate an outline from user-supplied text.'
  })
});
if (!response.ok) throw new Error((await response.json()).error);
let job = await response.json();
while (!['completed', 'failed'].includes(job.status)) {
  await new Promise(resolve => setTimeout(resolve, 800));
  job = await (await fetch(`${base}/api/scans/${job.id}`, {
    headers: { Cookie: cookie }
  })).json();
}
if (job.status === 'failed') throw new Error(job.error);
const report = await (await fetch(`${base}/api/scans/${job.id}/report`, {
  headers: { Cookie: cookie }
})).json();
console.log(report.summary);
```

### Status and errors

Job `status` is `queued`, `running`, `completed`, or `failed`. `stage` is
`queued`, `acquiring`, `analyzing`, `reviewing`, `reporting`, `completed`, or `failed`.
Completed jobs include `summary.score`, `summary.risk`, `summary.totalFindings`,
and `summary.coverageComplete`. Snapshots include `aiReview`, and completed
summaries include `aiStatus`. Reports include a separate `ai` record for review
status, evidence coverage, findings, advisory static reviews, usage and limitations.
An incomplete assessment can still be generated;
read its coverage and limitations before interpreting its score. Completed
summaries include `dependencyStatus` and reports include `dependencyReview`
with exact inventory, advisories, source, timestamps and coverage issues.
When coverage is incomplete and no finding contributes risk points, the label
is `Unassessed`; the UI displays a dash and an incomplete-coverage notice.
The numeric `score: 0` in JSON records observed points, not a safety verdict.

Failed jobs include a fixed, user-facing `error` message and an allowlisted
`errorCode`. Repository failures distinguish blocked network access
(`acquire_network_denied`), connectivity (`acquire_network`), timeout, TLS,
missing repository/reference, GitHub access refusal/rate limits/service errors,
download or extraction limits, and unsafe/corrupt archives. Raw exception text,
local paths, transport addresses, and response bodies are never returned as
diagnostics. Generic acquisition failures do not assume a repository is private.

A scan with a failed GPT phase can still have `status: completed` because its
static report is available. Inspect `summary.aiStatus`; when a specific GPT
failure is recorded, `summary.aiErrorCode` is allowlisted and
`summary.aiDiagnostic` contains fixed scanner-owned next-step text. The report
retains `ai.errorCode` and a fixed `ai.error` message. Codes include `credentials`,
`billing`, `model_access`, `rate_limit`, `network`, `invalid_request`, `timeout`,
`incomplete`, `refusal`, `response_limit`, `invalid`, `provider` and `unavailable`.
Provider response text is never copied into these diagnostics. See
[GPT troubleshooting](AI_REVIEW.md#troubleshooting-a-failed-review).

If a public repository fails with `acquire_network_denied`, the process running
AgentGuard needs outbound HTTPS access to `codeload.github.com`. A browser being
able to open GitHub does not establish that the scanner process can connect.
Grant network access in the tool/environment that starts AgentGuard, then restart
the server and retry. For normal local use, run `Start AgentGuard.cmd` from the
project folder in Windows. Keep certificate verification and archive checks
enabled. A server started in a restricted coding environment may inherit its
network restrictions; recheck a repository scan after restarting that process.

Errors return `{ "error": "human-readable message" }` with 400 for invalid
input, 401 for a missing/expired session, 403 for request-boundary violations,
404 for unavailable scans, 409 for unavailable reports, 413 for oversized input,
415 for an unsupported content type, or 429 for rate/queue capacity limits.
Unexpected server failures return a generic 500 without a stack trace or host
filesystem paths.

## Limits and execution model

- Two static-analysis worker threads; up to eight queued jobs, subject to a shared
  512 MiB budget for encoded input across running and queued jobs (429 when full).
- Five-minute execution deadline; 1,024 MiB old-generation JavaScript heap per
  worker. Node's worker memory limits do not cover every native buffer allocation.
- Explicit GPT jobs have a ten-minute deadline, including the bounded API phase.
- One hundred retained jobs and one hundred sessions per server.
- Ten submission attempts per minute per session; one simultaneous request body,
  with a five-minute upload deadline.
- 32 MiB per submitted file; one MiB per file analyzed by the built-in static scanner; up to 5,000 scanned files and 32 MiB total
  text scan input. Coverage identifies skipped files and exhausted scan budgets.
- A 4,096-character per-line processing bound makes long-line omissions explicit.
  Unsupported lexical syntax and unexamined executable entries also lower coverage.
- GitHub archives: 100 MiB compressed, 512 MiB expanded, and 25,000 entries.
  Acquisition has a three-minute deadline. Downloads are decompressed to a
  temporary file and extracted in bounded chunks instead of buffering whole
  archives in memory. Temporary disk use can approach 1 GiB per active scan.
- Four MiB maximum serialized report, excluding rendered HTML/font overhead.

`GET /api/session` includes `maxRepositoryDownloadBytes`,
`maxRepositoryExpandedBytes`, `maxRepositoryEntries`, `maxScannedFiles`,
`maxScanInputBytes`, `scanTimeoutSeconds`, and `aiScanTimeoutSeconds` alongside
upload and retention limits. Its `ai` object exposes provider, model and local
configuration readiness, never credentials. These budgets are server-owned;
scan submissions cannot override them.

Worker threads keep analysis off the HTTP event loop. They are resource-managed
workers, not an operating-system sandbox. Only AgentGuard's trusted scanner code
runs in them; submitted source is never imported, installed, or executed.

The web interface uses Cloudflare-inspired charcoal surfaces, orange controls,
outlined pill navigation, thin framed sections, dotted margins, and the supplied
embedded FT Kunst Grotesk fonts.
Its page has no third-party scripts or font requests. Report
documents keep their restrictive script hashes and offline resource policy.
Repository scans contact GitHub's archive host; uploads and pasted text require
no external service unless AI Review or dependency advisories are explicitly selected for that scan.
AI Review then contacts the selected provider's fixed Responses endpoint using
server-side credentials. OpenRouter routing is restricted to its OpenAI provider
with fallback disabled. Neither endpoint nor provider routing can be changed by
the scan input. Advisory lookup uses the fixed OSV public API with package
identities only. Persistent accounts/history, ZIP uploads, and web-triggered
Docker execution remain outside this web release.
