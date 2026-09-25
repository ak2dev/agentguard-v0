"""Bounded execution of trusted scanner binaries only. Not a sandbox boundary."""
import os
import signal
import subprocess
import tempfile
import threading


def run_bounded(command, *, cwd, input_bytes=None, timeout=90, max_output=16 * 1024 * 1024):
    with tempfile.TemporaryDirectory(prefix="agentguard-scanner-") as home:
        env = {key: value for key, value in os.environ.items() if key.upper() in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC")}
        env.update(HOME=home, USERPROFILE=home, TMP=home, TEMP=home, TMPDIR=home, NO_COLOR="1",
                   SEMGREP_SEND_METRICS="off", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
        process = subprocess.Popen(command, cwd=cwd, env=env, shell=False,
                                   stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=os.name != "nt",
                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        output, errors, total, overflow = [], [], [0], threading.Event()
        lock = threading.Lock()

        def kill():
            try:
                if os.name == "nt":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        def collect(stream, chunks):
            while chunk := stream.read(65536):
                with lock:
                    total[0] += len(chunk)
                    if total[0] > max_output:
                        overflow.set()
                        kill()
                        return
                    chunks.append(chunk)

        readers = [threading.Thread(target=collect, args=(process.stdout, output), daemon=True),
                   threading.Thread(target=collect, args=(process.stderr, errors), daemon=True)]
        for thread in readers:
            thread.start()

        def write():
            try:
                process.stdin.write(input_bytes)
                process.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        writer = threading.Thread(target=write, daemon=True) if input_bytes is not None else None
        if writer:
            writer.start()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            kill()
            process.wait(timeout=5)
            raise TimeoutError("Scanner execution deadline") from None
        finally:
            for thread in readers:
                thread.join(timeout=2)
        if overflow.is_set() or any(thread.is_alive() for thread in readers):
            kill()
            raise ValueError("Scanner output limit or unclosed child stream")
        return process.returncode, b"".join(output), b"".join(errors)
