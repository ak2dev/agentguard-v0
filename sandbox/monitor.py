"""Observer v2: protected root-owned traces, distinct unprivileged target UID.

Environment hooks use a bounded append-only pipe but are target-originated,
best-effort evidence rather than independently trusted memory observations.
"""
import ctypes
import errno
import json
import os
import platform
import re
import resource
import select
import signal
import stat
import subprocess
import sys
import threading

TRACE_LIMIT = 2 * 1024 * 1024
STATE_DIRECTORY = "/run/agentguard"
TRACE_PATH = STATE_DIRECTORY + "/trace.log"
PROBE_PATH = STATE_DIRECTORY + "/probe.log"
TRACE_SYSCALLS = "%file,%process,%network,fchdir"
ENV_LIMIT = 256 * 1024
PROOF_LIMIT = 2048
EXPECTED_PROOF = {"targetUid": 65532, "targetGid": 65532, "capabilities": "none", "noNewPrivileges": True}


class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]


def install_clone3_fallback():
    """Preserve clone3 denial with ENOSYS so libc can use filtered clone.

    gVisor's OCI filter converter currently ignores errnoRet and returns EPERM,
    which prevents libc's thread-creation fallback. Stack this deny-only filter
    before creating threads; children inherit it. Existing filters stay active.
    """
    architectures = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
    architecture = architectures.get(platform.machine())
    if architecture is None:
        raise RuntimeError("Unsupported seccomp compatibility architecture")
    with open("/proc/self/status", "r", encoding="ascii") as stream:
        fields = dict(line.split(":", 1) for line in stream if ":" in line)
    if fields.get("Seccomp", "").strip() != "2":
        raise RuntimeError("An existing runtime seccomp filter is required")
    instructions = (SockFilter * 7)(
        SockFilter(0x20, 0, 0, 4),              # Load seccomp_data.arch.
        SockFilter(0x15, 1, 0, architecture),   # Reject a different syscall ABI.
        SockFilter(0x06, 0, 0, 0),              # SECCOMP_RET_KILL_THREAD.
        SockFilter(0x20, 0, 0, 0),              # Load seccomp_data.nr.
        SockFilter(0x15, 0, 1, 435),            # clone3 on x86_64 and aarch64.
        SockFilter(0x06, 0, 0, 0x50000 | errno.ENOSYS),
        SockFilter(0x06, 0, 0, 0x7FFF0000),     # Defer other calls to existing filters.
    )
    program = SockFprog(len(instructions), instructions)
    libc = ctypes.CDLL(None, use_errno=True)
    operation = libc.prctl
    operation.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    operation.restype = ctypes.c_int
    if operation(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS.
        raise OSError(ctypes.get_errno(), "Cannot set no-new-privileges")
    address = ctypes.cast(ctypes.pointer(program), ctypes.c_void_p).value
    if operation(22, 2, address, 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER.
        raise OSError(ctypes.get_errno(), "Cannot install clone3 compatibility filter")


class BoundedPipe:
    """Root-owned receiver; only the write end is passed to the child."""
    def __init__(self, limit):
        self.reader, self.writer = os.pipe()
        self.limit = limit
        self.data = bytearray()
        self.truncated = False
        self.eof = False
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()

    def receive(self):
        try:
            while not self.stop.is_set():
                ready, _, _ = select.select([self.reader], [], [], 0.1)
                if not ready:
                    continue
                data = os.read(self.reader, 8192)
                if not data:
                    self.eof = True
                    break
                remaining = max(0, self.limit - len(self.data))
                self.data.extend(data[:remaining])
                if len(data) > remaining:
                    self.truncated = True
        except OSError:
            self.truncated = True

    def close_writer(self):
        if self.writer is not None:
            os.close(self.writer)
            self.writer = None

    def finish(self):
        self.close_writer()
        self.thread.join(timeout=1)
        self.stop.set()
        self.thread.join(timeout=0.3)
        os.close(self.reader)
        return bytes(self.data), self.truncated or not self.eof


def environment_records(data, truncated=False):
    """Validate bounded target-originated events; completeness is not trust."""
    reads = []
    try:
        if truncated or len(data) > ENV_LIMIT or not data.endswith(b"\n"):
            return reads, "incomplete"
        rows = [json.loads(line) for line in data.decode("ascii").splitlines()]
        if len(rows) < 2 or len(rows) > 2050 or rows[0] != {"type": "start"}:
            return reads, "incomplete"
        for row in rows[1:-1]:
            if not isinstance(row, dict) or row.get("type") != "access" or row.get("operation") not in ("read", "enumerate") or not isinstance(row.get("key"), str) or len(row["key"]) > 256:
                return reads, "incomplete"
            reads.append({"operation": row["operation"], "key": row["key"]})
        complete = rows[-1] == {"type": "complete", "truncated": False, "hooksReplaced": False}
        return reads, "complete" if complete else "incomplete"
    except (OSError, ValueError, UnicodeError):
        return reads, "incomplete"


def isolation_proof(data, truncated=False):
    try:
        return not truncated and data.endswith(b"\n") and json.loads(data.decode("ascii")) == EXPECTED_PROOF
    except (ValueError, UnicodeError):
        return False


def traced_command(runtime, entry, proof_fd, event_fd=-1, probe=False):
    return ["/usr/bin/strace", "-f", "-qq", "-s", "256", "-o", PROBE_PATH if probe else TRACE_PATH,
            "-e", "trace=execve" if probe else "trace=" + TRACE_SYSCALLS, "--", "/usr/bin/python3", "-I", "-S",
            "/opt/agentguard/target_launcher.py", runtime, entry, str(proof_fd), str(event_fd)]


def stop_tracer(process):
    """Reap the trusted tracer; the host must still remove the whole container."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except PermissionError:
        # Without CAP_KILL, group signalling may report EPERM for the target UID
        # even after signalling the root-owned tracer (notably under gVisor).
        # Kill only our trusted child directly; never grant broader privilege.
        process.kill()
    except ProcessLookupError:
        pass  # The process group exited between the deadline and the signal.
    process.wait(timeout=3)


def main():
    if len(sys.argv) != 4:
        return 2
    runtime, entry, seconds = sys.argv[1:]
    token = os.environ.pop("AGENTGUARD_MONITOR_TOKEN", "")
    if runtime not in ("python", "node", "shell", "mcp-python", "mcp-node", "mcp-shell") or not re.fullmatch(r"[a-f0-9-]{36}", token):
        return 2
    try:
        timeout = int(seconds)
    except ValueError:
        return 2
    if timeout < 1 or timeout > 120 or not entry.startswith("/sample/") or ".." in entry.split("/"):
        return 2
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    record = {"status": "failed", "exitCode": -1, "trace": "", "truncated": False, "environmentReads": [],
              "environmentStatus": "incomplete" if runtime == "python" else "not_supported", "environmentTrust": "target-instrumented",
              "isolation": {"version": 2, "verified": False, "observerUid": 0}}
    process = None
    captures = []
    try:
        directory = os.stat(STATE_DIRECTORY, follow_symlinks=False)
        if os.getuid() != 0 or os.geteuid() != 0 or not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or stat.S_IMODE(directory.st_mode) != 0o700:
            raise RuntimeError("Private observer directory or identity is invalid")
        os.umask(0o077)
        install_clone3_fallback()
        # Probe the complete privilege transition before running any sample.
        proof = BoundedPipe(PROOF_LIMIT)
        captures.append(proof)
        with open(os.devnull, "wb") as null:
            probe = subprocess.run(traced_command("probe", "/bin/true", proof.writer, probe=True),
                                   pass_fds=(proof.writer,), stdin=subprocess.DEVNULL, stdout=null, stderr=null, env=env, timeout=3, check=False)
        proof_bytes, proof_truncated = proof.finish()
        captures.remove(proof)
        with open(PROBE_PATH, "r", encoding="utf-8", errors="replace") as stream:
            probe_trace = stream.read(8192)
        if probe.returncode != 0 or 'execve("/bin/true"' not in probe_trace or not isolation_proof(proof_bytes, proof_truncated):
            raise RuntimeError("Cross-identity tracing or privilege transition unavailable")
        os.unlink(PROBE_PATH)
        resource.setrlimit(resource.RLIMIT_FSIZE, (TRACE_LIMIT, TRACE_LIMIT))
        proof = BoundedPipe(PROOF_LIMIT)
        captures.append(proof)
        events = BoundedPipe(ENV_LIMIT) if runtime == "python" else None
        if events:
            captures.append(events)
        descriptors = (proof.writer, events.writer) if events else (proof.writer,)
        discovery = BoundedPipe(65536) if runtime.startswith("mcp-") else None
        if discovery:
            captures.append(discovery)
        with open("/control/stdin", "rb") as source_input, open(os.devnull, "wb") as null:
            process = subprocess.Popen(traced_command(runtime, entry, proof.writer, events.writer if events else -1),
                                       pass_fds=descriptors, stdin=source_input, stdout=discovery.writer if discovery else null, stderr=null,
                                       env=env, cwd="/sample", start_new_session=True)
            proof.close_writer()
            if discovery:
                discovery.close_writer()
            if events:
                events.close_writer()
            try:
                record["exitCode"] = process.wait(timeout=timeout)
                record["status"] = "ok" if record["exitCode"] == 0 else "failed"
            except subprocess.TimeoutExpired:
                record["status"] = "timeout"
                stop_tracer(process)
                record["exitCode"] = 124
        proof_bytes, proof_truncated = proof.finish()
        captures.remove(proof)
        if not isolation_proof(proof_bytes, proof_truncated):
            raise RuntimeError("Missing verified target isolation proof")
        record["isolation"] = {"version": 2, "verified": True, "observerUid": 0, **EXPECTED_PROOF}
        if discovery:
            discovery_bytes, discovery_truncated = discovery.finish()
            captures.remove(discovery)
            record["mcpDiscovery"] = {"status": "failed"} if discovery_truncated else json.loads(discovery_bytes)
            if record["mcpDiscovery"].get("status") != "completed":
                record["status"] = "failed"
        with open(TRACE_PATH, "rb") as stream:
            trace = stream.read(TRACE_LIMIT + 1)
        record["truncated"] = len(trace) >= TRACE_LIMIT
        record["trace"] = trace[:TRACE_LIMIT].decode("utf-8", errors="replace")
        if "execve(" not in record["trace"]:
            record["status"] = "failed"
        if events:
            event_bytes, event_truncated = events.finish()
            captures.remove(events)
            record["environmentReads"], record["environmentStatus"] = environment_records(event_bytes, event_truncated)
            if record["environmentStatus"] != "complete" and record["status"] == "ok":
                record["status"] = "failed"
    except (OSError, ValueError, RuntimeError, TypeError, AttributeError, subprocess.SubprocessError):
        record["status"] = "failed"
    finally:
        if process is not None and process.poll() is None:
            try:
                stop_tracer(process)
            except (OSError, subprocess.SubprocessError):
                pass
        for capture in captures:
            try:
                capture.finish()
            except OSError:
                pass
    # Only root emits the framed record. The token is absent from target argv/env.
    print("AGENTGUARD_MONITOR_V2:" + token + ":" + json.dumps(record, ensure_ascii=True, separators=(",", ":")), flush=True)
    return 0 if record["status"] == "ok" and not record["truncated"] and record["environmentStatus"] != "incomplete" else 2


if __name__ == "__main__":
    sys.exit(main())
