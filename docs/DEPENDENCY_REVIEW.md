# Exact-version dependency advisory review

AgentGuard now builds a local dependency inventory from lockfiles and can check exact package versions against OSV. This is separate from the existing declaration and install-hook rules. It does not install or execute dependencies.

## Supported inventory

| Input | Version handling | Relationship evidence |
| --- | --- | --- |
| `package-lock.json` v2/v3 and `npm-shrinkwrap.json` | Exact npm package versions, including nested/hoisted transitive entries and registry aliases | Root declarations identify direct entries; other registry entries are transitive |
| npm v1 lockfiles | Exact versions, including nested dependency records | Nested entries are transitive; top-level entries are unknown because hoisting can mix direct and transitive packages |
| `requirements.txt` and `requirements-*.txt` | Exact `==` PyPI pins; normal environment markers, extras and hash continuations | Unknown: a requirements file may mix direct and transitive pins |
| `poetry.lock` | Ordinary `[[package]]` name/version records | Unknown; custom source records are excluded with a coverage issue |

Package identity is taken from structured JSON or bounded supported text records. Source URLs, credentials, install scripts, package contents and filenames are never included in advisory queries. Python names are normalized for registry matching. Registry identities in a lockfile remain untrusted declarations: private or mirrored packages may differ from a public package with the same name and version.

Missing locks, unsupported formats, unresolved versions, local/workspace links, malformed records and processing limits produce explicit inventory issues. pnpm, Yarn, uv, pip includes, Git dependencies, other language ecosystems and custom Poetry source resolution are not currently resolved. AgentGuard does not claim complete transitive coverage for these inputs.

## Privacy and network behavior

The default is local inventory only: `status: "not_requested"`, `packagesChecked: 0`, and advisory coverage incomplete when dependencies are present. Online review requires the caller's explicit per-scan `dependencyReview: true`. The only transmitted fields are package ecosystem, package name and exact version. Private package names can therefore be disclosed when online review is selected.

Online review uses a fixed HTTPS OSV batch endpoint. OSV returns ordered matches as advisory IDs; a separate fixed endpoint retrieves those records. Redirects, alternate endpoints and caller-supplied credentials are rejected. Returned links are never fetched. [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/), [OSV advisory API](https://google.github.io/osv.dev/get-v1-vulns/).

Normal limits are 2,000 inventoried package records, 100 identities per batch, 40 requests, a 15-second total deadline, 1 MiB per response, and 4 MiB total response data. Inventory input is limited to 10,000 records, 1 MiB per supported file and 16 MiB combined supported input. Limits are configurable within fixed ceilings through the library API. Large paginated advisory results are retained as partial results, with an explicit unexamined-page issue. API failures, invalid responses, missing advisory details, cancellations and limits never become a clean completed review.

## Findings and confidence

`DEPENDENCY_KNOWN_VULNERABILITY` findings retain exact package identity, relationship, source file/line and advisory ID. Explicit advisory severity labels are normalized. A missing label or a CVSS vector alone is reported as **advisory severity unknown**, with medium review priority; the scanner does not invent a CVSS score. OSV allows severity data in general or affected-package fields. [OSV schema](https://ossf.github.io/osv-schema/).

An advisory match identifies a known issue associated with a declared version. It does not establish reachability or exploitability in this application. A successful query returning no advisories is not proof of safety; publication delays and database gaps still apply. The report exposes inventory coverage separately from advisory coverage, with request counts and a check timestamp.

## Reproducible offline checks

The library accepts an explicitly supplied analyst-owned query snapshot. AgentGuard never loads a target repository's advisory snapshot or policy automatically. Each exact query must be represented, including empty `vulns` arrays for queries that returned no known advisories. Missing queries cause partial coverage. Snapshot provenance and freshness require analyst review; the result records a SHA-256 digest and supplied generation time.

```js
import { reviewDependencies } from './src/dependency-review.js';

const result = await reviewDependencies(sourceRecords, {
  snapshot: {
    version: 1,
    generatedAt: '2026-09-01T00:00:00.000Z',
    queries: [
      { package: { name: 'example-package', ecosystem: 'npm' },
        version: '1.2.3', vulns: [] }
    ]
  }
});
```

Tests use mocked responses and explicit synthetic snapshots. They cover exact transitive versions, privacy, unsupported input, dependency limits, malformed responses, stalled bodies, cancellation, advisory pagination and incomplete results. They make no live vulnerability API requests.
