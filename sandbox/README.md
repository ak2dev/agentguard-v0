# Restricted runtime analysis

The default profile requires Docker's Linux backend with gVisor `runsc` configured. Missing gVisor stops execution; there is no ordinary-container fallback. This new default has not passed a live smoke test on this host. See [current validation evidence](../docs/SECURITY_REVIEW_FOLLOWUP.md).

Build this trusted image from the AgentGuard project directory:

```console
docker build -t agentguard-sandbox:local ./sandbox
node src/cli.js doctor
node sandbox/smoke.mjs --run-docker
node src/cli.js scan ./my-extension --dynamic --entry main.py --runtime python --timeout 15
```

Before a release, run `npm ci --ignore-scripts` and `npm run release:gate`.
The gate runs JavaScript and Python unit tests, builds the trusted sandbox,
and executes the real Docker smoke suite. It fails when a required runtime is
missing and saves timestamped command logs, platform/image identities and
source hashes under `reports/release-gate/`. `npm test` runs both unit suites;
set `AGENTGUARD_PYTHON` when Python 3.10+ is installed outside PATH.

The image build and real Docker smoke suite passed locally on 12 September 2026 with Docker Desktop 4.90.0, Engine 29.7.2, and a Linux amd64 WSL2 backend using kernel `6.18.33.2-microsoft-standard-WSL2`. The [smoke output](../reports/runtime-validation-desktop/smoke.txt) and [runtime validation record](../docs/RUNTIME_VALIDATION.md) retain the result and image identity. This is one validated platform combination; remote CI, ARM64 and other deployments remain unverified. The observer remains experimental.

The unit suite checks restrictions, staging, privilege-transition logic and mocked lifecycles. The smoke test fails if Docker, gVisor, the image or tracing is unavailable. The base image is digest-pinned; Debian packages still resolve during the trusted build, so the full image is not reproducibly pinned. Scanning never downloads images or installs target dependencies. Never build a target-supplied Dockerfile.

The base is `node:22-bookworm-slim@sha256:48e4b67d85f87bd551df43704e24d252f56cc5f8e9718841aace50f19948f0f9`, taken from the retained September 19 trusted build log. The scanner host requires Node `^22.18.0 || >=24.11.0`. Python observer unit checks are required by `npm test` and the release gate.

On a dedicated disposable Linux VM, explicitly select `--sandbox-isolation disposable-vm` for the CLI, smoke test or release gate. This is an operator attestation; AgentGuard cannot verify that the VM is disposable or dedicated. The root observer remains inside the target container. CI runs both profiles on its disposable Ubuntu runner; configuration alone is not a successful validation.

The selected image is inspected locally and its immutable image ID is used. The v2 compatibility label is not an authenticity attestation; v1 images are rejected. Docker's default seccomp policy is retained. A harmless `/bin/true` probe exercises tracing across the full privilege transition first; if tracing or isolation verification is denied, the sample does not execute. Observer v2 gives only the trusted root monitor/tracer `SETUID`, `SETGID`, `SETPCAP` and `SYS_PTRACE`. The launcher drops every capability set before target execution. AgentGuard does not use privileged mode or disable seccomp. This increases trusted-observer privilege compared with v1 and requires validation on your deployment host.

The entry is a relative path inside a bounded snapshot of the source project (5,000 files, 5,000 directories, 10,000 directory entries, 32 nested levels, 1 MiB per file, 32 MiB total). Directory entries are streamed and counted, including skipped names. Links, junctions, hard links, non-regular files and traversal are rejected. `.git`, `node_modules`, `.venv`, `venv`, and `__pycache__` directories are excluded. If other files exceed the budget, the run fails instead of executing a silently truncated snapshot. Pause editors or other writers during staging: this is not a race-proof boundary against a hostile process concurrently modifying the host filesystem.

Only the staged source and a bounded stdin input file are mounted read-only. Source files explicitly supplied for analysis, including a project `.env`, are part of that snapshot; do not put real credentials into deliberately hostile test samples. No other project, home directory, host environment values, Docker socket, or writable host directory is mounted. The user-supplied runtime command and package scripts never execute on the host. The host runs only Docker with a literal argument vector.

Container controls:

- Trusted observer is container root with four explicit capabilities. Target real/effective/saved UID and GID are 65532, supplementary groups are empty, and inheritable/permitted/effective/bounding/ambient capability sets must all be zero. `no-new-privileges` is required and verified before target exec.
- Read-only root and source, isolated network and IPC, default seccomp.
- 256 MiB memory with no additional swap, half a CPU, 64 processes, 256 open files.
- 32 MiB target-only `/tmp` and a separate 8 MiB root-only `/run/agentguard`, both `nosuid,nodev,noexec`; file and core-dump limits.
- A 1–120 second entry deadline, an outer Docker deadline, bounded host output and Docker logs.
- Explicit removal by a generated container name on success, failure, and timeout, with a retry. Cleanup failure makes the run incomplete and gives the container name for manual removal.

Python, Node, and shell entry points are supported. Targets receive only a minimal container environment and can write scratch files under `/tmp`. Target stdout and stderr are discarded, avoiding accidental credential exposure in reports. For MCP servers, `--stdin requests.jsonl` sends your explicit protocol exchanges (up to 64 KiB); this is not an interactive MCP discovery client. Dependencies must already exist in a trusted image. Runtime dependencies omitted from staging can cause the entry to fail, and that is reported as incomplete.

The successful real smoke run includes a JSON-RPC fixture with a vendored local helper. A separate fixture requiring an excluded `node_modules` package fails as expected and reports the staging exclusion. This validates that dependency gap reporting; it does not establish successful execution of ordinary installed MCP packages. The run also detects a credential-path access after more than 30,000 trace lines and verifies container removal after a detached-child timeout.

The monitor follows process creation and file/network syscalls with `strace`. Reports retain file paths, executable names and IP/port attempts, omit command arguments, and redact common token forms. A filename itself can still contain sensitive text; handle security reports as sensitive data. Denied attempts are identified as such. A network-disabled container cannot establish whether an external request would succeed, and syscall traces generally identify IPs rather than original DNS domain names. Filesystem observations are syscall attempts, not proof that data was actually read or exfiltrated.

For the selected Python entry, a launcher instruments `os.environ` / `os.environb` key reads, `os.getenv` (which uses `os.environ`), and environment-key enumeration. The report includes key names and sensitive-looking key findings; it never intentionally records values. Hooks start before the entry is loaded. These are best-effort Python hooks: native `getenv`, replacement or bypass of hooks, child interpreters, and Node/shell environment reads are outside their coverage. An entry using `os._exit` bypasses the hook completion record and is reported as incomplete, even with a zero exit code. Key-only events use a bounded pipe whose receiver is in the root monitor; the target has no mutable observation file and cannot overwrite previously received bytes. Events are limited to 2,048 distinct access records and 256 KiB; key names are limited to 256 characters. Missing, malformed, truncated, or visibly replaced hooks make Python coverage incomplete. A hostile interpreter can still bypass hooks or fabricate pipe events. Reports explicitly label this evidence `target-instrumented`; protocol completion does not make it independently trusted.

Reading an environment variable from process memory is not a syscall. There is no claim of complete environment access monitoring. The observer covers only executed paths, has no comprehensive taint tracking, and does not observe other memory-only operations. System-call traces are bounded to 2 MiB. Truncation, a missing completion record or target-execution trace, failed entry or trace interference makes the scan incomplete. Paths and environment key names can themselves contain sensitive text; treat exported reports accordingly.

Observer v2 separates UIDs and stores trace files in root-owned mode-0700 `/run/agentguard`. Before running target code, the trusted launcher closes unexpected inherited descriptors, emits a verified identity proof, closes that proof channel and execs the chosen runtime with a minimal environment. The target receives no monitor framing token. That token is supplied in the root monitor environment, not its process command line; the target must not be able to open root process environment or file descriptors. Real integration tests assert these boundaries and attempts to rewrite the trace, signal the observer and regain root. Default PID namespace isolation remains; PID 1 exit and verified Docker removal terminate remaining processes. Containers still share the host kernel, and the observer/parser and ptrace interface remain trusted attack surface. Use a disposable dedicated VM for deliberately hostile samples. See [runtime validation](../docs/RUNTIME_VALIDATION.md) for the recorded platform result and remaining deployment requirements.
