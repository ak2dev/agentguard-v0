"""Trusted privilege transition, executed by the root tracer before target code.

No target modules or paths are imported until UID/GID, capabilities and
no-new-privileges have been checked. The proof pipe closes before target exec.
"""
import ctypes
import errno
import json
import os
import sys

TARGET_UID = 65532
TARGET_GID = 65532
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
TARGET_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/tmp/home", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}


def close_unneeded_descriptors(keep):
    # Do not depend on strace's descriptor inheritance behavior. In particular,
    # a root-opened trace descriptor must never reach unprivileged target code.
    for item in os.listdir("/proc/self/fd"):
        descriptor = int(item)
        if descriptor > 2 and descriptor not in keep:
            try:
                os.close(descriptor)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise


def prctl(option, arg2=0, arg3=0, arg4=0, arg5=0):
    libc = ctypes.CDLL(None, use_errno=True)
    operation = libc.prctl
    operation.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    operation.restype = ctypes.c_int
    if operation(option, arg2, arg3, arg4, arg5) != 0:
        raise OSError(ctypes.get_errno(), "Privilege transition failed")


def privilege_state():
    with open("/proc/self/status", "r", encoding="ascii") as stream:
        fields = dict(line.split(":", 1) for line in stream if ":" in line)
    if any(name not in fields or int(fields[name].strip(), 16) != 0 for name in CAPABILITY_FIELDS):
        raise RuntimeError("Target capabilities were not fully cleared")
    if fields.get("NoNewPrivs", "").strip() != "1":
        raise RuntimeError("Target no-new-privileges is missing")
    if os.getresuid() != (TARGET_UID,) * 3 or os.getresgid() != (TARGET_GID,) * 3 or os.getgroups():
        raise RuntimeError("Target identity transition is incomplete")
    return {"targetUid": TARGET_UID, "targetGid": TARGET_GID, "capabilities": "none", "noNewPrivileges": True}


def drop_privileges():
    if os.getuid() != 0 or os.geteuid() != 0:
        raise RuntimeError("The trusted launcher must start as container root")
    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    prctl(8, 0)  # PR_SET_KEEPCAPS: UID transition must clear permitted capabilities.
    prctl(47, 4)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    for capability in range(64):
        try:
            prctl(24, capability)  # PR_CAPBSET_DROP, needs trusted CAP_SETPCAP.
        except OSError as error:
            if error.errno != errno.EINVAL:
                raise
    os.setgroups([])
    os.setresgid(TARGET_GID, TARGET_GID, TARGET_GID)
    os.setresuid(TARGET_UID, TARGET_UID, TARGET_UID)
    return privilege_state()


def main():
    if len(sys.argv) != 5:
        return 2
    runtime, entry, proof_argument, event_argument = sys.argv[1:]
    try:
        proof_fd, event_fd = int(proof_argument), int(event_argument)
        if proof_fd < 3 or (event_fd != -1 and event_fd < 3) or proof_fd == event_fd:
            return 2
        if runtime == "probe":
            if entry != "/bin/true":
                return 2
            command = ["/bin/true"]
        elif runtime in ("mcp-python", "mcp-node", "mcp-shell"):
            if not entry.startswith("/sample/") or ".." in entry.split("/"):
                return 2
            command = ["/usr/bin/python3", "-I", "-S", "/opt/agentguard/mcp_probe.py", runtime[4:], entry]
        elif runtime in ("python", "node", "shell"):
            if not entry.startswith("/sample/") or ".." in entry.split("/"):
                return 2
            if runtime == "python" and event_fd < 3:
                return 2
            command = {
                "python": ["/usr/bin/python3", "-I", "-B", "/opt/agentguard/python_runner.py", entry, str(event_fd)],
                "node": ["/usr/bin/node", entry],
                "shell": ["/bin/sh", entry]
            }[runtime]
        else:
            return 2
        close_unneeded_descriptors({proof_fd, event_fd})
        state = drop_privileges()
        # This pipe carries only trusted-launcher proof; target code receives no
        # descriptor for it and cannot rewrite root-owned monitor state.
        data = (json.dumps(state, separators=(",", ":")) + "\n").encode("ascii")
        while data:
            count = os.write(proof_fd, data)
            if not count:
                raise OSError("Isolation proof write failed")
            data = data[count:]
        os.close(proof_fd)
        if event_fd >= 3:
            if runtime == "python":
                os.set_inheritable(event_fd, True)
            else:
                os.close(event_fd)
        os.makedirs("/tmp/home", mode=0o700, exist_ok=True)
        os.execve(command[0], command, TARGET_ENV)
    except (OSError, ValueError, RuntimeError):
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
