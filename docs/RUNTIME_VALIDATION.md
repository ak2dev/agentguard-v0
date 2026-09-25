# Runtime observer v2 validation

gVisor is required by default and the base image is digest-pinned. Both isolation
profiles run in the [GitHub release validation workflow](https://github.com/ak2dev/agentguard/actions/workflows/runtime-validation.yml).
Use a completed run for the exact commit being deployed; a successful
disposable-VM job alone does not establish gVisor compatibility. Older runs
below describe their historical ordinary-container profile.

## Latest verified CI run

On 22 September 2026 at 20:16 UTC (23 September in Asia/Calcutta),
[release validation run 35778937798](https://github.com/ak2dev/agentguard/actions/runs/35778937798)
passed for commit `f8d2b937fcf359822486c7b955c1db4a41c6ef43`, matching the
unchanged scanner checkout tested in this task. Both `gvisor` and
`disposable-vm` jobs completed all seven release-gate steps: **499 JavaScript
tests, 25 Python tests, Docker version/platform checks, a fresh trusted image
build, immutable image inspection, and all 12 live smoke cases per profile**.
Neither Linux test suite skipped a test. Each job verified removal of all twelve
fixture containers and unchanged hashes for 137 release inputs.

Both jobs ran on GitHub-hosted Ubuntu 24.04 x86_64 runners with Docker Engine
28.0.4, kernel `6.17.0-1022-azure` and cgroup v2. Node was v24.21.0 in the
gVisor job and v24.20.0 in the disposable-VM job. Their independently built
images were:

| Isolation profile | Image used by every smoke case |
| --- | --- |
| gVisor | `sha256:85f24fea5724c73a1bfe01c4195e436d6fb02d56cf16f32ab0b3c8fe49709b9a` |
| Disposable VM | `sha256:c0b422e55ba40a4961d4526f72189d48459c550a47fdfa4b19269e237f9cdb42` |

Both profiles detected `DYN_CREDENTIAL_ACCESS` after 30,635 trace lines.
Expected failed workloads (missing hook completion, excluded dependency and
malformed MCP output) and the detached-child timeout satisfied their negative
assertions; they were not skipped smoke cases. The run's two
`release-validation-linux-amd64-*` artifacts retain platform details, source
hashes, test logs, image inspection and individual smoke results under the
workflow's 30-day artifact retention policy.

The local Windows recheck found Docker Desktop 4.92.0 / Engine 29.8.0 reachable
with the Linux WSL2 backend, but without a configured `runsc` runtime. The default
smoke invocation therefore correctly refused target execution. No local
isolation fallback was selected. Local JavaScript tests passed 498/499 with one
host-restricted file-symlink skip; all 25 Python tests passed after granting
access to the existing Python installation. The first sandboxed `npm test`
attempt had stopped at Python discovery, not at a failing test assertion.

These CI results validate the asserted integration behavior for the recorded
commit and platforms. They do not establish absence of container escapes,
complete runtime coverage, or gVisor compatibility on the local Docker Desktop
host. No scanner code or test expectations were changed for this run.

## Historical validation

The September remediation adds `.github/workflows/runtime-validation.yml` as an
explicit Linux Docker gate. It records image inspection, kernel and Docker
versions, scanner commit/file digests and smoke output. The updated smoke checks actual
seccomp state, daemon-confirmed container removal after detached-child timeout,
and JSON-RPC workloads with vendored and excluded package dependencies. See
[the remediation record](REVIEW_REMEDIATION.md) for coverage and remaining work.

On 21 September 2026, the full local release gate passed on Docker Desktop
4.91.0 / Engine 29.8.0, Linux amd64 kernel
`6.18.33.2-microsoft-standard-WSL2`, using the explicit ordinary-container
profile for scanner-owned fixtures. There were 498 passing JavaScript tests,
one Windows symlink skip, and 22 passing Python tests. The rebuilt image
`sha256:20456d5364f07147d88e6927a27e6c9dcc846b1c3e104ee3d155d9fea6bf2c90`
passed all twelve smoke fixtures, including MCP discovery and malformed output
rejection. Docker Desktop on this host has no `runsc` runtime; gVisor is tested
on the disposable Linux CI runner. Local evidence is retained under
`reports/local-docker-validation/2026-09-21T15-13-49-095Z/`.

The previous observer and target shared a user identity and writable trace location. Observer v2 creates an explicit identity and file-permission boundary. **The real smoke suite passed on the Windows Docker Desktop / WSL2 Linux amd64 platform recorded below.** The implementation remains experimental; this result does not establish compatibility or isolation on other deployment platforms. Mocked tests alone are not evidence that a host's kernel, seccomp policy or container configuration permits the required tracing.

## Implemented boundary

The trusted monitor and tracer run as root within the container with only `SETUID`, `SETGID`, `SETPCAP` and `SYS_PTRACE`. Cross-identity tracing requires observer privilege; clearing the target bounding capability set requires `SETPCAP`. The target launcher sets `no-new-privileges`, clears ambient and bounding capabilities, empties supplementary groups, sets every UID/GID slot to 65532 and verifies all five capability sets are empty. An unsuccessful transition stops before target exec. Docker retains its default seccomp policy and adds neither privileged mode nor host PID access. [Docker runtime capability controls](https://docs.docker.com/engine/containers/run/), [Linux capability bounding-set operation](https://man7.org/linux/man-pages/man2/PR_CAPBSET_DROP.2const.html).

Root-only trace storage is in an 8 MiB, mode-0700 `/run/agentguard` tmpfs. Target scratch space is a separate 32 MiB tmpfs owned by UID 65532. Both use `nosuid,nodev,noexec`. Existing network isolation, read-only root/source/control mounts, resource limits, outer deadline and verified removal remain. No target dependency is installed and no target command runs on the host.

The launcher closes unexpected inherited file descriptors, so a root-opened trace descriptor cannot accidentally pass into target code. A dedicated proof pipe is closed before target exec. The framing token is placed only in the root monitor's environment, absent from monitor command-line arguments and the target environment. Target stdout and stderr remain discarded. UID separation protects root process environment, file descriptors and signal permissions under the normal Linux permission model; these properties must pass the integration assertions below.

At the deadline the monitor stops its trusted tracer. If signalling the mixed
UID process group reports a permission error, it kills and reaps the tracer
directly without adding `CAP_KILL`. Host-side Docker container removal remains
mandatory for all descendants, including children that detached into a new
session. The smoke fixture requires proof that such a child started, a timeout
result with verified target isolation, and daemon-confirmed container removal.

Python hook events are distinct from the protected syscall trace. A root-owned pipe receiver prevents rewriting prior collected bytes, but the writing interpreter is untrusted and can forge events or bypass hooks. The report retains `environmentTrust: "target-instrumented"`. A valid hook completion record proves protocol completion only. Native environment reads, child interpreters and other memory-only behavior remain outside coverage.

## Required real integration run

The release gate requires Node `^22.18.0 || >=24.11.0`, Python 3.10+ and a
running Linux Docker engine. For the default gVisor profile, configure the
Docker runtime with `sudo runsc install -- --oci-seccomp`, then restart Docker.
gVisor disables loading OCI seccomp filters by default; this option applies
Docker's filter inside the sandbox so the smoke suite can verify active
filtering. The seccomp assertion remains mandatory in both isolation profiles.
See the upstream [runtime flag](https://github.com/google/gvisor/blob/master/runsc/config/flags.go)
and [installation argument handling](https://github.com/google/gvisor/blob/master/runsc/cmd/install.go).

The trusted monitor stacks a small inherited seccomp filter before starting any
threads. It keeps `clone3` denied with `ENOSYS`, allowing libc to fall back to
`clone` under the existing runtime filter. This compensates for gVisor's current
[OCI action converter](https://github.com/google/gvisor/blob/master/runsc/specutils/seccomp/seccomp.go),
which discards the configured error number and returns `EPERM`. No syscall is
newly allowed. Startup fails if the runtime's filter is missing, the architecture
is outside x86_64/aarch64, or the additional filter cannot be installed. The smoke
suite verifies the inherited denial in the unprivileged target.

Install the locked scanner dependencies, then run:

```console
npm ci --ignore-scripts
npm run release:gate
```

`npm test` runs both JavaScript and Python unit tests. `test:js` and
`test:python` select one suite for development; neither replaces the release
gate. If Python is outside PATH, set `AGENTGUARD_PYTHON` to its executable path.

`release:gate` runs both unit suites, records Docker version/platform details,
builds the trusted image with `--pull`, records its immutable identity and runs
the real smoke suite. Any missing dependency, failed assertion or unavailable
Docker engine fails the gate. A timestamped directory under
`reports/release-gate/` retains each command's output, exit status, timing and
source SHA-256 values. Source, test, fixture and schema files are hashed before
and after the run; a change fails validation so a success cannot be attached
to sources edited during the gate. Fixture Markdown is included. The build
writes its immutable image ID with `--iidfile`; inspection and every smoke
fixture use that exact ID, so changing the local image tag cannot substitute
another image between build and validation. The workflow uploads this directory even
on failure. A workflow file establishes the gate definition, not proof that
remote CI has passed.

This gate is mandatory release policy. Configure `Release validation / linux-docker`
as a required check in the hosting repository and make any publishing job depend
on its success. Branch-protection and publishing policy were not checked by
the validation above. Missing Docker or a failed smoke
check always fails the local gate and the configured workflow job.

For a focused runtime check, build only the scanner-owned Dockerfile on a
disposable Linux Docker test host:

```console
docker build -t agentguard-sandbox:local ./sandbox
node sandbox/smoke.mjs --run-docker
```

The flag is mandatory. The command exits nonzero when Docker, a compatible v2 image or any assertion is unavailable/fails. It never converts an unavailable runtime into a skipped success. The image is inspected and executed by immutable image ID; the compatibility label is not an authenticity signature. Existing v1 images must be rebuilt.

The integration harness creates only scanner-owned temporary fixtures and exercises:

- Actual Python, Node and shell execution under UID/GID 65532.
- All target capability sets empty and `NoNewPrivs` enabled.
- No inherited trace descriptor, framing token or writable observer trace.
- Denied access to root monitor source, process environment and output descriptors.
- Denied root recovery and observer signal permission.
- Read-only source and usable target scratch space.
- Credential-path and network attempts, key-only hooks and discarded spoofed stdout.
- Missing hook completion, explicit deadlines and container/snapshot cleanup.
- A credential access after more than 30,000 actual syscall trace lines, with complete analysis and the expected finding.

Only the chosen entry and supplied inputs are exercised. The trusted observer now has more privilege than the v1 observer, and the monitor, tracer, Linux kernel and trace parser remain attack surface. Kernel exploits, alternate namespaces, bypassed hooks, timing interference and dormant behavior are not ruled out by a passing harness. Analyze deliberately hostile samples in a disposable dedicated VM.

## Current evidence

The **final follow-up release gate passed on September 19 at `11:20:45Z`**:
433 JavaScript tests passed (one host-restricted file-symlink test skipped),
all 13 Python tests passed, the trusted image build passed, and all ten real
smoke checks passed with all ten containers removed. The build, inspection and
every fixture identify `sha256:1213ac9df0819b056df654e27a76d0f945c5fd6f50e8cbd428dd9ca52fa73fe1`.
The platform was Docker Desktop 4.90.0 / Engine 29.7.2, Linux amd64 under WSL2,
kernel `6.18.33.2-microsoft-standard-WSL2`, cgroup v2; the scanner host used
Node v24.11.0 on Windows x64. The late credential fixture analyzed 30,635 lines
with complete analysis and the expected finding. Expected failed/timeout
workloads are asserted negative test cases, not skipped tests.

The [gate summary](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/summary.json)
contains all seven passing steps and 123 source-file hashes. The
[smoke log](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/smoke.txt)
records each fixture and cleanup count; the
[evidence audit](../reports/review-20260919/evidence-audit.json) confirms matching
image IDs and unchanged sources after the gate. This is an observed local Linux
container run, not a remote CI result. Earlier successful runs remain below as
historical evidence for their own source/image versions.

The **complete release gate subsequently passed** on September 13 at `03:14:31Z`: 415 JavaScript tests passed (one host-restricted symlink test skipped), all 13 Python tests passed, the trusted Docker build passed, and all ten real smoke checks passed with all ten containers removed. Its final image is `sha256:a5ee2f635f01bbe6b2b5fac7e1bb197070cec2d728d72d6ef3262fb2bf9b7abb`. The [final gate summary](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/summary.json) records all seven successful steps and 104 source-file hashes; the [final smoke log](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/smoke.txt) identifies that image on every fixture. See [the full review record](REVIEW_FIXES_2026_09.md) for benchmark results and remaining limits. The focused run below preceded this final gate and used its own image identity.

On 13 September 2026 (local time), a fresh `docker build --pull` and the updated explicit real smoke suite passed on Docker Desktop 4.90.0, Docker Engine 29.7.2, Linux amd64, kernel `6.18.33.2-microsoft-standard-WSL2`, cgroup v2. The host ran Node v24.11.0 on Windows x64. The harness ran ten fixtures and verified removal of all ten containers through the Docker daemon. It asserted active kernel seccomp filtering, a successful vendored JSON-RPC workload, the expected failure for an excluded `node_modules` dependency, and cleanup after a detached-child timeout. `late-credential.py` produced 30,635 parsed lines, complete analysis and `DYN_CREDENTIAL_ACCESS`.

The successful image identity is:

```text
sha256:4dc2fce84e54e43e88ab88d0f789de385a0d959c3fbb5b4c72fb0bc6f4a13b35
```

The build resolved `node:22-bookworm-slim` to `sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5`; this identifies that build's base without pinning future rebuilds.

Fresh evidence is retained in [per-fixture smoke output](../reports/review-fixes/runtime-20260913/smoke.txt), [image inspection](../reports/review-fixes/runtime-20260913/image.json), [platform details](../reports/review-fixes/runtime-20260913/platform.json), [Docker version](../reports/review-fixes/runtime-20260913/docker-version.json) and [build log](../reports/review-fixes/runtime-20260913/build.txt). The updated Python test command also passed all 13 observer unit tests. This focused run is separate from the complete release gate and does not imply a remote CI success.

The previous successful run from 12 September remains available in [its validation summary](../reports/runtime-validation-desktop/validation-summary.json) and [smoke output](../reports/runtime-validation-desktop/smoke.txt). Its image was `sha256:4d0a2a9de67a69097602f236f33e88a560085ae23e26b65212c45bd8349365af`; it does not identify the fresh rebuild above.

Live execution exposed two integration defects that mocked tests had not found:

- The build-context allowlist excluded `python_runner.py` and `target_launcher.py`, despite Dockerfile COPY instructions requiring them. Both are now included.
- The local logging driver rejected compression with `max-file=1`. The command now explicitly sets `compress=false`, preserving its one-file, 8 MiB log bound. The [Docker local logging options](https://docs.docker.com/engine/logging/drivers/local/) document the compression setting.

Docker Desktop was installed per-user and was absent from this process's PATH. This validation prepended its `resources/bin` directory for the command process. A terminal or AgentGuard process needs Docker on PATH to use the standard `docker` command; no permanent machine/user environment setting was changed.

The vendored JSON-RPC helper completed. The separate `node_modules` fixture failed as expected because staging excludes that directory. This does not validate ordinary installed MCP dependencies, every workload, native Linux hosts, ARM64, or remote CI. Real trace byte-limit saturation remains separately unit-tested. The original Docker-unavailable attempt remains historical evidence in `reports/review-docker-smoke.log`; it is superseded for this platform by the successful run above.
