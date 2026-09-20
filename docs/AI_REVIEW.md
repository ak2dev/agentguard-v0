# Optional AI security review

AgentGuard combines its local static rules with an optional AI Review of selected
source excerpts. AI Review is **off by default for every scan**. Neither mode
certifies a tool as safe, and AI can still miss issues or misinterpret code.

**Prompt injection remains an unresolved limitation.** Source comments, documentation,
metadata, or first-pass proposals can persuade either review pass to omit an issue,
invent a plausible explanation, or endorse a false positive using a real quote.
The controls below constrain what AgentGuard sends and accepts; they do not prove
that the model followed its instructions. Every requested AI result includes this
limitation, including reports where both requests completed.

## Set up your API key

1. Obtain an API key for your OpenAI or OpenRouter API account. Usage is billed to that
   account; configuring AgentGuard does not create an account or credit balance.
2. In the AgentGuard folder, double-click **Configure AI.cmd**. Paste the key
   into the local prompt; its input is hidden. Do not paste the key into chat.
3. Restart AgentGuard using **Restart AgentGuard.cmd**. For a foreground development session, stop it with Ctrl+C and run `npm start` again.
4. Refresh the scanner. Select **Add AI Review** for the specific scan you want
   to send to the displayed provider. The checkbox resets after each successful
   submission. OpenRouter reviews send selected excerpts through OpenRouter to
   its OpenAI model provider; direct OpenAI reviews go to OpenAI.

The local setup writes `.agentguard-ai.json` beside AgentGuard's own package.
This is a plaintext credential file: keep it private. Writes request private file
permissions where the operating system supports them; on Windows, access also
depends on the folder's existing access controls. The file is excluded from Git
and the release ZIP. The key is never included in browser assets, API session
metadata, reports, or scan inputs. Remove the file to remove this local setup.

Alternatively, set **one** of `OPENAI_API_KEY` or `OPENROUTER_API_KEY` in the server
environment. Either takes precedence over the local file; setting both makes the
configuration unavailable until you choose one. OpenRouter keys are identified
by their `sk-or-v1-` format, including keys saved with the earlier local setup.
They are never sent to OpenAI's direct endpoint. An OpenAI key placed in
`OPENROUTER_API_KEY` is rejected rather than sent to the wrong service.

| Provider | Optional model setting | Default model |
| --- | --- | --- |
| OpenAI | `AGENTGUARD_OPENAI_MODEL` | `gpt-6-astra` |
| OpenRouter | `AGENTGUARD_OPENROUTER_MODEL` | `openai/gpt-6-astra` |

Models must support Responses, structured outputs and high reasoning effort.
OpenRouter is restricted to OpenAI model identifiers. Automatic model/provider
fallback is disabled; a failure does not send the key to a different service.
The selected account must have access and sufficient credits or budget.
Configuration readiness means valid local settings, not successful authentication
or a verified balance. The key setup saves locally without an automatic API call.

Only AgentGuard's own fixed configuration location is read at startup. Settings
inside a submitted repository cannot configure the provider, key, model, limits,
or endpoint. If optional local settings are damaged, static scanning still starts.

## What is sent and how it is reviewed

The local scanner first reads source without importing it, installing dependencies,
or executing it. It collects secrets for best-effort redaction, preserving source
line numbers. AI selection prioritizes files with static findings, skill and
configuration files, then other source files. It includes nearby lines around
static findings and fills the remaining budget with available file content.

JSON/JSONC configuration is parsed before selection. Sensitive values are
collected recursively, including multiline and escaped literals; known values
and supported escaped spellings are redacted throughout the scanned sources.
Files withheld for privacy never count as reviewed. A sensitive configuration
that cannot be structurally parsed withholds source across the scan to prevent
unknown values leaking through another file. With no eligible evidence, no AI
request is made and review coverage remains incomplete. Non-sensitive unsupported
configuration formats are withheld individually. See [static hardening](STATIC_HARDENING.md).

At most **30 files**, **24 KiB of numbered excerpts per file**, and **192 KiB of
numbered source excerpts overall** are selected. Metadata and relevant static
findings accompany those excerpts. Environment files, credential locations,
private-key files and AgentGuard's local key file are excluded. Redaction cannot
guarantee that every unknown or computed secret is removed; only opt in when you
are comfortable sending the selected project content to the displayed provider.

Two requests are made to the selected provider's fixed Responses endpoint:

- OpenAI: `https://api.openai.com/v1/responses`
- OpenRouter: `https://openrouter.ai/api/v1/responses`

OpenRouter requests restrict downstream routing to `openai`, disable fallback,
require support for the requested parameters and set `data_collection: deny`.
These routing restrictions do not replace the services' privacy terms or promise
zero retention. No custom endpoint, additional model provider or plugin can be
specified by submitted files or browser requests.

1. A security review proposes actionable findings and contextual opinions on
   static findings, using structured output and original file/line references.
2. A fresh verification request challenges those proposals and searches for
   benign explanations, using the same selected source context.

Repository instructions and model proposals are explicitly treated as untrusted
data. Only scanner-owned review instructions and the task for each pass enter the
trusted instruction field; source, metadata, static findings, and first-pass
proposals remain JSON data in a user message. Generated first-pass text is redacted
again before the verification request. Neither request has tools, code execution or browsing. Returned structures
are validated locally. Invented files, invalid line ranges, unsupported quotes,
ambiguous identifiers, incomplete responses and refusals cannot become findings.
New AI findings need an exact nontrivial source quote plus a second-pass support
verdict with overlapping source evidence. **Evidence matching verifies a source
reference; it does not prove vulnerability or exploitability.** The second pass
uses the same model, so the two reviews can share errors.

Static-review quotes must also include the original static finding's line in both
passes; unrelated benign text elsewhere in the same file cannot justify dismissing
that finding. Model tool-call responses and extra fields such as score, coverage,
suppressed rules, or endpoint overrides fail local validation. No returned code,
command, recommendation, or URL is executed or contacted by the review pipeline.

Requests use `store: false`. This disables response storage for later API
retrieval; it does **not** promise zero retention. Provider logging, account
privacy settings and applicable data controls still apply. See
[OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data) and
[OpenRouter data collection](https://openrouter.ai/docs/guides/privacy/data-collection).

## Results and limits

The AI report tab records status, selected-file coverage, model, requests, token
usage when returned, supported new findings, and advisory reviews of static
findings. The JSON, HTML, text and SARIF exports retain that information.
Static reviews can say supported, likely false positive, or uncertain. They do
not erase a static finding or automatically lower its score. Scoring version 1.2
avoids counting corroboration twice when a AI finding matches one compatible
static rule at an overlapping source location. The shared contribution uses the
higher weight; all evidence and finding provenance remain in the report.
Any high finding sets a score floor of 60; any critical finding sets a floor of 80.
Ambiguous matches and distinct issues remain separate. The score is a review
priority, not a probability or independently validated detection rate.

Partial source coverage, invalid model output, unavailable credentials, provider
errors and timeouts remain visible. If requested AI Review is incomplete, the
combined assessment is marked incomplete while its static assessment remains
available. An unconfigured web request is rejected before submission; the CLI
can still produce a static report with AI status unavailable.

Each AI Review permits at most two requests, 16,000 output tokens per request,
1 MiB per response and three minutes total for the API phase. Requests are not
automatically retried. Web jobs with AI enabled have a ten-minute overall
deadline; ordinary static web jobs retain five minutes. These are bounded review
budgets, not a fixed monetary cost. Large repositories commonly have partial AI
coverage even when their static scan is complete.

## CLI and API

```console
node src/cli.js scan ./my-extension --ai-review --out reports/my-extension
```

The CLI loads the private local setup only when `--ai-review` is requested.
Without that flag, source is not sent to a AI provider. A requested but incomplete review
returns the existing incomplete-assessment exit code, 2, alongside the report.

In a session-authenticated `POST /api/scans` body, include `"aiReview": true`
to opt in. Omitting it or setting it to false uses only the local static scanner.
The field must be a boolean. Client-supplied keys, models, endpoints and limits
are rejected. `GET /api/session` exposes only the provider's public readiness
and model information. See [the web API guide](WEB_API.md) for authentication.

Official references used for this integration:

- [Responses API](https://developers.openai.com/api/docs/guides/migrate-to-responses)
- [Structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs)
- [Model guidance](https://developers.openai.com/api/docs/guides/latest-model)
- [OpenRouter Responses API](https://openrouter.ai/docs/api_reference/responses/overview)
- [OpenRouter provider routing](https://openrouter.ai/docs/guides/routing/provider-selection)

## Troubleshooting a failed review

The report and scan result show a fixed diagnostic and next step. The raw provider
response, API key and request identifiers are never shown as diagnostic text.

| Diagnostic | Action |
| --- | --- |
| `credentials` | Save a valid replacement key with Configure AI.cmd and restart. |
| `billing` | Check the selected provider account's credits, API budget and key spending limits. HTTP 402 means the request lacks sufficient funding; it does not prove the balance is zero. |
| `model_access` | Check account permissions and the selected model setting. |
| `rate_limit` | Wait before retrying and reduce concurrent AI requests. |
| `network` | Check the server's network access, proxy and firewall. |
| `invalid_request` | Check model compatibility and use the current AgentGuard version. |
| `timeout`, `incomplete`, `response_limit` | Try a smaller input and inspect partial coverage. |

If a key has been shared in chat or another public location, revoke it through its
provider and save a replacement locally. AgentGuard cannot add funds or rotate
keys on your behalf.

## Validation status

Mocked provider responses exercise the real two-pass request and validation code,
including source redaction, strict opt-in, missing credentials, refusal, malformed
output, invented evidence, disagreement, limits, timeout, and cancellation. The
real scan worker is covered with a mocked provider. OpenRouter tests additionally
cover key/domain separation, fixed downstream routing, legacy key setup and
billing failures. A live diagnostic on 10 September 2026 identified an OpenRouter
key incorrectly used with the earlier OpenAI-only implementation (HTTP 401).
After routing was corrected, OpenRouter returned HTTP 402 for insufficient credits
or budget. **A successful live AI Review remains unverified until the selected
account can fund the request.** The check used an inert synthetic sample; no
repository content or credentials were copied into diagnostic artifacts.
The regression tests do not establish real-world AI detection accuracy. That
requires independently labelled repositories, reproducible model settings, and
measuring both missed vulnerabilities and false positives.

The adversarial transport suite (`test/ai-adversarial.test.js`) intercepts both
serialized requests with source, metadata, and first-pass instruction attacks.
It checks fixed routing and instruction roles, generated-secret redaction,
rejection of tool output and report-control fields, and static-review evidence
alignment. Integrated scans verify that hostile false-positive opinions and
lower-severity AI corroboration cannot remove or downgrade static findings, and
that a completed AI Review cannot make unresolved composition coverage complete.
These tests exercise AgentGuard's local boundaries with controlled responses;
they do not measure whether a live model resists the injected instructions.
