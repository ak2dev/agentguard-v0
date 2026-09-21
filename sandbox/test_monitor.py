"""Trusted observer tests with mocked child processes; never execute a sample.

Run with: python -m unittest discover -s sandbox -p test_monitor.py
These tests also run on Windows, where the container-only resource module is
stubbed. The optional Docker smoke test validates the real runtime separately.
"""
import contextlib
import ctypes
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import stat
import sys
import types
import unittest
from unittest.mock import MagicMock, patch


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if os.name == "nt":
    with patch.dict(sys.modules, {"resource": types.SimpleNamespace(RLIMIT_FSIZE=1, setrlimit=lambda *_: None)}):
        monitor = load_module("agentguard_test_monitor", "monitor.py")
else:
    monitor = load_module("agentguard_test_monitor", "monitor.py")
runner = load_module("agentguard_test_runner", "python_runner.py")
launcher = load_module("agentguard_test_launcher", "target_launcher.py")

TRACE = b'42 execve("/usr/bin/python3", ["python3"], 0x0) = 0\n'
TOKEN = "12345678-1234-1234-1234-123456789abc"


def event_bytes(*events):
    return ("\n".join(json.dumps(event) for event in events) + "\n").encode("ascii")


EVENTS = event_bytes({"type": "start"}, {"type": "access", "operation": "read", "key": "TEST_API_TOKEN"}, {"type": "complete", "truncated": False, "hooksReplaced": False})


class MonitorTests(unittest.TestCase):
    def invoke(self, trace=TRACE, events=EVENTS, probe_ok=True, timeout=False, proof_ok=True, private_directory=True, runtime="python", discovery=None, seccomp_ok=True, group_signal_error=None, tracer_signal_error=None):
        streams = []

        class FakePipe:
            def __init__(self, limit):
                self.writer = 900 + len(streams)
                self.limit = limit

            def close_writer(self):
                self.writer = None

            def finish(self):
                if self.limit == monitor.PROOF_LIMIT:
                    return event_bytes(monitor.EXPECTED_PROOF) if proof_ok else b'{}\n', False
                if self.limit == 65536:
                    return discovery or b"", discovery is None
                return events or b"", events is None

        def fake_open(filename, mode, **_kwargs):
            if filename == monitor.PROBE_PATH:
                return io.StringIO('execve("/bin/true", [], 0x0) = 0' if probe_ok else "")
            if filename == monitor.TRACE_PATH:
                if trace is None:
                    raise FileNotFoundError(filename)
                return io.BytesIO(trace)
            if filename in (os.devnull, "/control/stdin"):
                stream = io.BytesIO()
                streams.append(stream)
                return stream
            raise AssertionError(f"Unexpected monitor file access: {filename}")

        child = MagicMock(pid=4242)
        child.wait.side_effect = [subprocess.TimeoutExpired("strace", 1), 0] if timeout else None
        child.wait.return_value = 0
        child.kill.side_effect = tracer_signal_error
        child.poll.return_value = 0
        captured = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("builtins.open", side_effect=fake_open))
            stack.enter_context(patch.object(monitor, "BoundedPipe", FakePipe))
            stack.enter_context(patch.object(monitor.os, "stat", return_value=types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | (0o700 if private_directory else 0o777))))
            stack.enter_context(patch.object(monitor.os, "getuid", return_value=0, create=True))
            stack.enter_context(patch.object(monitor.os, "geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(monitor.os, "umask"))
            stack.enter_context(patch.object(monitor, "install_clone3_fallback", side_effect=None if seccomp_ok else OSError("denied")))
            stack.enter_context(patch.object(monitor.os, "unlink"))
            stack.enter_context(patch.dict(os.environ, {"AGENTGUARD_MONITOR_TOKEN": TOKEN}))
            kill = stack.enter_context(patch.object(monitor.os, "killpg", side_effect=group_signal_error, create=True))
            stack.enter_context(patch.object(monitor.signal, "SIGKILL", 9, create=True))
            stack.enter_context(patch.object(monitor.resource, "setrlimit"))
            stack.enter_context(patch.object(monitor.subprocess, "run", return_value=types.SimpleNamespace(returncode=0 if probe_ok else 1)))
            popen = stack.enter_context(patch.object(monitor.subprocess, "Popen", return_value=child))
            stack.enter_context(patch.object(monitor.sys, "argv", ["monitor.py", runtime, "/sample/main.py", "1"]))
            stack.enter_context(contextlib.redirect_stdout(captured))
            code = monitor.main()
        lines = captured.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("AGENTGUARD_MONITOR_V2:" + TOKEN + ":"))
        record = json.loads(lines[0].split(":", 2)[2])
        return code, record, popen, kill, streams

    def test_discovery_metadata_is_separate_from_protected_trace(self):
        discovery = {"status": "completed", "protocolVersion": "2025-06-18", "tools": [{"name": "fixture"}], "toolsCalled": 0}
        code, record, popen, _, _ = self.invoke(runtime="mcp-node", discovery=event_bytes(discovery))
        self.assertEqual(code, 0)
        self.assertEqual(record["mcpDiscovery"], discovery)
        self.assertEqual(record["environmentStatus"], "not_supported")
        self.assertNotEqual(popen.call_args.kwargs["stdout"], popen.call_args.kwargs["stderr"])
        self.assertNotIn(TOKEN, popen.call_args.kwargs["env"])
        self.assertTrue(record["isolation"]["verified"])

    def test_missing_or_malformed_discovery_does_not_pass(self):
        for discovery in (None, b"not-json", b"[]", event_bytes({"status": "failed"})):
            with self.subTest(discovery=discovery):
                code, record, _, _, _ = self.invoke(runtime="mcp-node", discovery=discovery)
                self.assertEqual(code, 2)
                self.assertEqual(record["status"], "failed")

    def test_target_streams_are_separate_from_monitor_record(self):
        code, record, popen, _, streams = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(record["status"], "ok")
        self.assertEqual(record["environmentReads"], [{"operation": "read", "key": "TEST_API_TOKEN"}])
        kwargs = popen.call_args.kwargs
        self.assertIs(kwargs["stdout"], kwargs["stderr"])
        self.assertIn(kwargs["stdout"], streams)
        self.assertNotIn("AGENTGUARD_MONITOR_V2", record["trace"])
        self.assertNotIn("AGENTGUARD_MONITOR_TOKEN", kwargs["env"])
        self.assertNotIn(TOKEN, popen.call_args.args[0])
        self.assertEqual(record["isolation"]["targetUid"], 65532)
        self.assertTrue(record["isolation"]["verified"])
        self.assertIn("/opt/agentguard/target_launcher.py", popen.call_args.args[0])
        self.assertNotIn("TEST_API_TOKEN", kwargs["env"])

    def test_denied_probe_never_starts_target(self):
        code, record, popen, _, _ = self.invoke(probe_ok=False)
        self.assertEqual(code, 2)
        self.assertEqual(record["status"], "failed")
        popen.assert_not_called()

    def test_failed_seccomp_installation_never_starts_target(self):
        code, record, popen, _, _ = self.invoke(seccomp_ok=False)
        self.assertEqual(code, 2)
        self.assertFalse(record["isolation"]["verified"])
        popen.assert_not_called()

    def test_missing_or_truncated_trace_never_succeeds(self):
        for trace in (None, b"", TRACE + b" " * monitor.TRACE_LIMIT):
            with self.subTest(trace_length=None if trace is None else len(trace)):
                code, record, *_ = self.invoke(trace=trace)
                self.assertEqual(code, 2)
                self.assertTrue(record["status"] == "failed" or record["truncated"])

    def test_missing_malformed_or_incomplete_environment_log_fails(self):
        variants = [None, b"not JSON\n", b'{}', event_bytes({"type": "start"}), event_bytes({"type": "start"}, {"type": "complete", "truncated": True, "hooksReplaced": False}), event_bytes({"type": "start"}, {"type": "complete", "truncated": False, "hooksReplaced": True})]
        for events in variants:
            with self.subTest(events=events):
                code, record, *_ = self.invoke(events=events)
                self.assertEqual(code, 2)
                self.assertEqual(record["environmentStatus"], "incomplete")

    def test_deadline_kills_process_group_and_preserves_timeout(self):
        code, record, _, kill, _ = self.invoke(timeout=True)
        self.assertEqual(code, 2)
        self.assertEqual(record["status"], "timeout")
        self.assertEqual(record["exitCode"], 124)
        kill.assert_called_once()

    def test_mixed_uid_signal_denial_reaps_tracer_and_preserves_timeout_evidence(self):
        code, record, popen, kill, _ = self.invoke(timeout=True, group_signal_error=PermissionError(errno.EPERM, "denied"))
        self.assertEqual(code, 2)
        self.assertEqual(record["status"], "timeout")
        self.assertEqual(record["exitCode"], 124)
        self.assertTrue(record["isolation"]["verified"])
        self.assertEqual(record["trace"], TRACE.decode())
        kill.assert_called_once()
        popen.return_value.kill.assert_called_once()
        popen.return_value.wait.assert_called_with(timeout=3)

    def test_unrecoverable_tracer_signal_denial_still_fails_closed(self):
        code, record, popen, _, _ = self.invoke(timeout=True, group_signal_error=PermissionError(errno.EPERM, "denied"), tracer_signal_error=PermissionError(errno.EPERM, "denied"))
        self.assertEqual(code, 2)
        self.assertEqual(record["status"], "failed")
        self.assertFalse(record["isolation"]["verified"])
        popen.return_value.kill.assert_called_once()

    def test_exited_process_group_is_reaped_without_signalling_unrelated_processes(self):
        code, record, popen, _, _ = self.invoke(timeout=True, group_signal_error=ProcessLookupError(errno.ESRCH, "gone"))
        self.assertEqual(code, 2)
        self.assertEqual(record["status"], "timeout")
        popen.return_value.kill.assert_not_called()
        popen.return_value.wait.assert_called_with(timeout=3)

    def test_missing_isolation_proof_or_public_observer_directory_never_starts_target(self):
        for options in ({"proof_ok": False}, {"private_directory": False}):
            code, record, popen, *_ = self.invoke(**options)
            self.assertEqual(code, 2)
            self.assertFalse(record["isolation"]["verified"])
            popen.assert_not_called()

    def test_append_only_receiver_caps_collected_bytes_and_records_overflow(self):
        capture = monitor.BoundedPipe.__new__(monitor.BoundedPipe)
        capture.reader, capture.limit = 100, 4
        capture.data, capture.truncated, capture.eof = bytearray(), False, False
        capture.stop = types.SimpleNamespace(is_set=lambda: False)
        with patch.object(monitor.select, "select", return_value=([100], [], [])), patch.object(monitor.os, "read", side_effect=[b"abc", b"def", b""]):
            capture.receive()
        self.assertEqual(capture.data, b"abcd")
        self.assertTrue(capture.truncated)
        self.assertTrue(capture.eof)


class SeccompCompatibilityTests(unittest.TestCase):
    def test_filter_denies_clone3_on_supported_abis_without_overriding_other_filters(self):
        for machine, architecture in (("x86_64", 0xC000003E), ("aarch64", 0xC00000B7)):
            instructions = []

            def prctl(option, value, address, *_args):
                if option == 22:
                    self.assertEqual(value, 2)
                    program = ctypes.cast(address, ctypes.POINTER(monitor.SockFprog)).contents
                    instructions.extend((row.code, row.jt, row.jf, row.k) for row in program.filter[:program.len])
                return 0

            libc = MagicMock()
            libc.prctl.side_effect = prctl
            with patch.object(monitor.platform, "machine", return_value=machine), patch("builtins.open", return_value=io.StringIO("Seccomp:\t2\n")), patch.object(monitor.ctypes, "CDLL", return_value=libc):
                monitor.install_clone3_fallback()
            self.assertEqual(libc.prctl.call_args_list[0].args, (38, 1, 0, 0, 0))

            # Execute the generated classic BPF instead of asserting its layout.
            def evaluate(syscall, arch):
                index, accumulator = 0, 0
                while index < len(instructions):
                    code, yes, no, value = instructions[index]
                    if code == 0x20:
                        accumulator = {0: syscall, 4: arch}[value]
                    elif code == 0x15:
                        index += yes if accumulator == value else no
                    elif code == 0x06:
                        return value
                    else:
                        self.fail(f"Unexpected BPF instruction: {code}")
                    index += 1
                self.fail("Filter did not return an action")

            for syscall in range(1024):
                self.assertEqual(evaluate(syscall, architecture), (0x50000 | errno.ENOSYS) if syscall == 435 else 0x7FFF0000)
                self.assertEqual(evaluate(syscall, 0x40000003), 0)

    def test_missing_runtime_filter_and_unknown_architecture_fail_closed(self):
        for machine, status in (("x86_64", "Seccomp:\t0\n"), ("aarch64", ""), ("unknown", "Seccomp:\t2\n")):
            with patch.object(monitor.platform, "machine", return_value=machine), patch("builtins.open", return_value=io.StringIO(status)), patch.object(monitor.ctypes, "CDLL") as libc:
                with self.assertRaises(RuntimeError):
                    monitor.install_clone3_fallback()
                libc.assert_not_called()

    def test_failed_native_installation_is_not_silently_accepted(self):
        for results in ([-1], [0, -1]):
            libc = MagicMock()
            libc.prctl.side_effect = results
            with patch.object(monitor.platform, "machine", return_value="x86_64"), patch("builtins.open", return_value=io.StringIO("Seccomp:\t2\n")), patch.object(monitor.ctypes, "CDLL", return_value=libc):
                with self.assertRaises(OSError):
                    monitor.install_clone3_fallback()


class PythonHookTests(unittest.TestCase):
    def invoke(self, mocked_entry):
        written = bytearray()

        def write(_fd, data):
            written.extend(data)
            return len(data)

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(runner.os, "set_inheritable"))
            stack.enter_context(patch.object(runner.os, "write", side_effect=write))
            stack.enter_context(patch.object(runner.os, "close"))
            stack.enter_context(patch.object(runner.runpy, "run_path", side_effect=mocked_entry))
            stack.enter_context(patch.object(runner.sys, "argv", ["python_runner.py", "/sample/main.py", "999"]))
            stack.enter_context(patch.object(runner.sys, "path", list(sys.path)))
            runner.main()
        return [json.loads(line) for line in written.decode("ascii").splitlines()]

    def test_getenv_and_environ_observe_keys_without_values(self):
        def fake_entry(*_args, **_kwargs):
            self.assertEqual(os.getenv("AGENTGUARD_UNIT_API_KEY"), "dummy-unit-value")
            os.environ.get("AGENTGUARD_UNIT_MISSING")
            list(os.environ)

        with patch.dict(os.environ, {"AGENTGUARD_UNIT_API_KEY": "dummy-unit-value"}):
            records = self.invoke(fake_entry)
        self.assertEqual(records[0], {"type": "start"})
        self.assertIn({"type": "access", "operation": "read", "key": "AGENTGUARD_UNIT_API_KEY"}, records)
        self.assertIn({"type": "access", "operation": "read", "key": "AGENTGUARD_UNIT_MISSING"}, records)
        self.assertIn({"type": "access", "operation": "enumerate", "key": "*"}, records)
        self.assertNotIn("dummy-unit-value", json.dumps(records))
        self.assertEqual(records[-1], {"type": "complete", "truncated": False, "hooksReplaced": False})

    def test_environment_hook_budget_marks_incomplete(self):
        def fake_entry(*_args, **_kwargs):
            for number in range(10):
                os.getenv("AGENTGUARD_UNIT_MISSING_" + str(number))

        with patch.object(runner, "MAX_EVENTS", 3):
            records = self.invoke(fake_entry)
        self.assertEqual(len([row for row in records if row["type"] == "access"]), 3)
        self.assertTrue(records[-1]["truncated"])


class PrivilegeTransitionTests(unittest.TestCase):
    def test_zero_capability_state_requires_all_sets_and_all_identity_ids(self):
        data = "\n".join(field + ":\t0000000000000000" for field in launcher.CAPABILITY_FIELDS) + "\nNoNewPrivs:\t1\n"
        with patch("builtins.open", return_value=io.StringIO(data)), patch.object(launcher.os, "getresuid", return_value=(65532,) * 3, create=True), patch.object(launcher.os, "getresgid", return_value=(65532,) * 3, create=True), patch.object(launcher.os, "getgroups", return_value=[], create=True):
            self.assertEqual(launcher.privilege_state(), monitor.EXPECTED_PROOF)
        for malformed in (data.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000080000"), data.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"), data.replace("CapAmb:\t0000000000000000", "Missing:\t0")):
            with patch("builtins.open", return_value=io.StringIO(malformed)):
                with self.assertRaises(RuntimeError):
                    launcher.privilege_state()

    def test_privilege_drop_clears_bounding_set_before_user_transition(self):
        calls = []
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(launcher.os, "getuid", return_value=0, create=True))
            stack.enter_context(patch.object(launcher.os, "geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(launcher, "prctl", side_effect=lambda *args: calls.append(("prctl", args))))
            stack.enter_context(patch.object(launcher.os, "setgroups", side_effect=lambda value: calls.append(("groups", value)), create=True))
            stack.enter_context(patch.object(launcher.os, "setresgid", side_effect=lambda *args: calls.append(("gid", args)), create=True))
            stack.enter_context(patch.object(launcher.os, "setresuid", side_effect=lambda *args: calls.append(("uid", args)), create=True))
            stack.enter_context(patch.object(launcher, "privilege_state", return_value=monitor.EXPECTED_PROOF))
            self.assertEqual(launcher.drop_privileges(), monitor.EXPECTED_PROOF)
        self.assertEqual(len([item for item in calls if item[0] == "prctl" and item[1][0] == 24]), 64)
        self.assertEqual(calls[-3:], [("groups", []), ("gid", (65532,) * 3), ("uid", (65532,) * 3)])

    def test_target_exec_requires_verified_drop_and_closes_isolation_proof_channel(self):
        actions = []
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(launcher.sys, "argv", ["launcher", "python", "/sample/main.py", "999", "998"]))
            stack.enter_context(patch.object(launcher, "close_unneeded_descriptors"))
            stack.enter_context(patch.object(launcher, "drop_privileges", side_effect=lambda: actions.append("drop") or monitor.EXPECTED_PROOF))
            stack.enter_context(patch.object(launcher.os, "write", side_effect=lambda _fd, data: actions.append("proof") or len(data)))
            stack.enter_context(patch.object(launcher.os, "close", side_effect=lambda fd: actions.append(("close", fd))))
            stack.enter_context(patch.object(launcher.os, "set_inheritable"))
            stack.enter_context(patch.object(launcher.os, "makedirs"))
            execution = stack.enter_context(patch.object(launcher.os, "execve", side_effect=lambda *_: actions.append("exec")))
            launcher.main()
        self.assertEqual(actions, ["drop", "proof", ("close", 999), "exec"])
        self.assertEqual(execution.call_args.args[2], launcher.TARGET_ENV)
        self.assertNotIn("AGENTGUARD_MONITOR_TOKEN", execution.call_args.args[2])
        with patch.object(launcher.sys, "argv", ["launcher", "node", "/sample/main.js", "999", "-1"]), patch.object(launcher, "close_unneeded_descriptors"), patch.object(launcher, "drop_privileges", side_effect=RuntimeError("denied")), patch.object(launcher.os, "execve") as execution:
            self.assertEqual(launcher.main(), 2)
            execution.assert_not_called()

    def test_target_does_not_inherit_unexpected_observer_descriptors(self):
        with patch.object(launcher.os, "listdir", return_value=["0", "1", "2", "3", "4", "5", "6"]), patch.object(launcher.os, "close") as close:
            launcher.close_unneeded_descriptors({4, 6})
        self.assertEqual([call.args[0] for call in close.call_args_list], [3, 5])


if __name__ == "__main__":
    unittest.main()
