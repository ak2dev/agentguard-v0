"""Best-effort key-only hooks for one Python entry. Not a security boundary.

This trusted launcher runs only inside the Docker sandbox. It never records
environment values. Native getenv, replacement hooks, and subprocess runtimes
can bypass these Python-level observations.
"""
import json
import os
import runpy
import sys

EVENT_LIMIT = 256 * 1024
MAX_EVENTS = 2048


def main():
    if len(sys.argv) != 3:
        return 2
    entry = sys.argv[1]
    if not entry.startswith("/sample/") or ".." in entry.split("/"):
        return 2
    try:
        descriptor = int(sys.argv[2])
        if descriptor < 3:
            return 2
        os.set_inheritable(descriptor, False)
    except (ValueError, OSError):
        return 2
    write, close, encode = os.write, os.close, json.dumps
    seen = set()
    used = 0
    truncated = False

    def emit(record):
        nonlocal used
        data = (encode(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        used += len(data)
        while data:
            count = write(descriptor, data)
            if not count:
                raise OSError("Environment observation write failed")
            data = data[count:]

    def observe(operation, key):
        nonlocal truncated
        # Never stringify arbitrary objects or read the value associated with a key.
        if isinstance(key, bytes):
            key = key.decode("utf-8", errors="replace")
        elif not isinstance(key, str):
            return
        if len(key) > 256:
            truncated = True
            key = key[:256]
        item = (operation, key)
        if item in seen:
            return
        if len(seen) >= MAX_EVENTS or used + 2048 > EVENT_LIMIT:
            truncated = True
            return
        seen.add(item)
        emit({"type": "access", "operation": operation, "key": key})

    cls = type(os.environ)
    original_get, original_iter = cls.__getitem__, cls.__iter__

    def observed_get(self, key):
        observe("read", key)
        return original_get(self, key)

    def observed_iter(self):
        observe("enumerate", "*")
        return original_iter(self)

    emit({"type": "start"})
    cls.__getitem__, cls.__iter__ = observed_get, observed_iter
    try:
        # Restore normal script import/argv behavior after starting observation.
        sys.argv = [entry]
        sys.path.insert(0, os.path.dirname(entry))
        runpy.run_path(entry, run_name="__main__")
    finally:
        replaced = cls.__getitem__ is not observed_get or cls.__iter__ is not observed_iter
        cls.__getitem__, cls.__iter__ = original_get, original_iter
        try:
            emit({"type": "complete", "truncated": truncated, "hooksReplaced": replaced})
        finally:
            close(descriptor)
    return 0


if __name__ == "__main__":
    sys.exit(main())
