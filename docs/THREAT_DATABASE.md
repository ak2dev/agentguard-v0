# Offline threat intelligence

AgentGuard Core downloads official structured feeds and builds a local SQLite
snapshot. The `threat-db` analyzer is selected by default in the core CLI, API and
dashboard. It sends neither submitted source nor package inventory to a service.
The existing Node CLI's optional OSV API lookup remains a separate workflow.

## Sources and scope

| Source | Use |
| --- | --- |
| [OSV npm and PyPI bulk exports](https://google.github.io/osv.dev/data/) | Advisory matching against exact package versions, including malicious-package records supplied by OSV's sources |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Increase priority when an already matched advisory has an exact CVE/alias in KEV |
| [Official CISA mirror](https://github.com/cisagov/kev-data) | Only permitted fallback if the CISA download fails; the manifest records its use |

This database covers npm and PyPI dependencies. It does not replace AgentGuard's
permission, prompt, code, tool-combination or behavioral checks, and does not
claim to contain every threat. Other ecosystems, operating systems and container
images still need their applicable scanners and separately pinned databases.

The download completed at **2026-09-24 19:47 UTC** (September 25 in India):

| Feed | Downloaded records | Withdrawn records excluded |
| --- | ---: | ---: |
| npm | 229,387 | 684 |
| PyPI | 25,711 | 578 |
| CISA KEV, catalog `2026.09.24` | 1,723 | N/A |

OSV counts are records, not unique vulnerabilities: multiple advisory IDs may
describe one issue. The verified snapshot is
`67d003bdab6cbae6754942708fa2df096fa01b873e82784cb3f754179b55941b`.
[The checked-in receipt](../data/threat-intelligence/verified-snapshot.json)
records source URLs, response dates, byte counts, SHA-256 hashes and scan results.
It is historical evidence, not a promise that this revision stays current.

## Refresh and scan

On Windows, double-click **Update Threat Database.cmd**, then use
**Start AgentGuard Core.cmd**. Or run:

```powershell
.\.venv\Scripts\agentguard-core.exe threat-update
.\.venv\Scripts\agentguard-core.exe threat-status
.\.venv\Scripts\python.exe scripts/core-threat-smoke.py
```

The updater requires outbound HTTPS only to its fixed public feed hosts. It
downloads approximately 253 MB at this verification, so allow several minutes
and adequate disk space. It validates bounded ZIP/JSON inputs, never extracts
archive paths or executes downloaded material, checks SQLite integrity, and
publishes `current.json` only when every required feed succeeds. A failed refresh
preserves the prior pointer. No scheduled refresh is installed automatically.

Snapshots live under `.agentguard-core/threat-db/<snapshot-id>/` by default.
They are ignored by Git; the repository contains the updater and receipt, not a
large database binary. A fresh clone must run the updater. Changing
`AGENTGUARD_STORAGE` changes the storage root. Retain old snapshots referenced by
retained scan reports if those scans need to be reproduced.

Each request pins the available snapshot before queueing. Workers verify the
manifest and database hash before analysis, check the database hash again after
analysis, and never switch an existing request to a newly refreshed snapshot.
JSON and SARIF reports retain the snapshot identity, feed revisions, inventory
scanner/rule identities, coverage and package count. CycloneDX describes the
component inventory; it is not a findings report.

The authenticated dashboard shows the active snapshot and download time.
Snapshots fetched over 24 hours ago produce partial coverage, as do unsupported
ranges, incomplete inventory or resource limits. Missing data is unsupported;
invalid or altered data fails visibly. Re-submit after a refresh to use new data.

## Matching and interpretation

The matcher follows [OSV's range semantics](https://ossf.github.io/osv-schema/)
for npm SemVer and PyPI PEP 440 versions, explicit version lists and supported
ecosystem ranges. Unknown GIT/custom ranges are recorded as coverage gaps.
Supported inventories include npm lockfiles, exact `requirements*.txt` and
`requirements*.lock` pins, and ordinary Poetry records. Inputs are not installed.

Findings are **inferred package/version matches**, not observed exploitation.
CISA enrichment does not establish that this installation was exploited or that
an unmatched issue is harmless. Unknown severity uses medium review priority.
Duplicate source advisories retain separate rule IDs; findings are not a count
of unique CVEs. Feed data and descriptions are untrusted evidence, never agent
instructions or policy updates.

The real-feed smoke run found 15 advisory records for deliberately old Requests
and Lodash versions. AgentGuard's dependency audit initially found 37 records.
After updating FastAPI/Starlette, PyJWT, setuptools, wheel, pytest and Vite,
it found **zero matches among 140 package records** in this snapshot. Both runs
remain partial because some advisory ranges cannot be evaluated. The dependency
audit also flags the omitted application entry point: only six dependency files
were submitted, not the entire application. These results are not a safety
certification or an independent benchmark.

## Deployment and attribution

Treat feed publication as an operator permission. The Compose template mounts
`threat-data` read-only in both API and static worker processes. Provision that
volume from the operator's verified snapshot directory, including `current.json`,
using readable file permissions. Run updates outside the worker network boundary;
API and workers must not acquire arbitrary feed URLs or rewrite the trusted
volume. The development launcher uses one local account and is not this hosted
permission boundary. Deployment volume provisioning has not been tested locally.

OSV aggregates independently licensed databases. Preserve their attribution when
redistributing derived data. Relevant upstream sources include the
[GitHub Advisory Database (CC-BY 4.0)](https://github.com/github/advisory-database),
[PyPA advisory database (CC-BY 4.0)](https://github.com/pypa/advisory-database),
and [OpenSSF malicious packages (Apache 2.0)](https://github.com/ossf/malicious-packages).
[CISA's KEV data is CC0](https://github.com/cisagov/kev-data/blob/develop/LICENSE).
AgentGuard transforms records into an index and retains original advisory IDs
and source URLs; this does not imply endorsement by those organizations.
