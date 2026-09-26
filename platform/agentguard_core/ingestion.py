"""Content-addressed snapshots. Never import code or run installation/checkout hooks."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from uuid import uuid4
from .contracts import Artifact, canonical, digest
from .upload_limits import MAX_ARCHIVE, MAX_TOTAL, MAX_FILE, MAX_FILES, MAX_ENTRIES
EXCLUDED = {".git", "node_modules", ".venv", "venv", "__pycache__"}
RESERVED = re.compile(r"^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)", re.I)


def safe_path(value: str) -> str:
    if not isinstance(value, str) or len(value) > 512 or not value or "\\" in value or ":" in value:
        raise ValueError("Invalid artifact path")
    parts = value.split("/")
    if len(parts) > 32 or any(not p or p in (".", "..") or p.endswith((" ", ".")) or
                             RESERVED.match(p) or any(ord(c) < 32 or ord(c) == 127 for c in p) for p in parts):
        raise ValueError("Unsafe artifact path")
    if PurePosixPath(value).is_absolute():
        raise ValueError("Absolute paths are forbidden")
    return value


def open_regular(path: Path):
    """Anchor parent traversal; check the opened Windows handle before reading bytes."""
    path = path.absolute()
    if os.name != "nt":
        directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory)
                directory = child
            return os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        finally:
            os.close(directory)
    import ctypes
    import msvcrt
    from ctypes import wintypes
    descriptor = os.open(path, os.O_RDONLY | os.O_BINARY)
    try:
        function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
        function.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        function.restype = wintypes.DWORD
        buffer = ctypes.create_unicode_buffer(32768)
        length = function(msvcrt.get_osfhandle(descriptor), buffer, len(buffer), 0)
        final = buffer.value
        if final.startswith("\\\\?\\UNC\\"):
            final = "\\\\" + final[8:]
        elif final.startswith("\\\\?\\"):
            final = final[4:]
        if not length or length >= len(buffer) or os.path.normcase(final) != os.path.normcase(str(path)):
            raise ValueError("Opened file traverses a link or changed parent")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def regular_read(path: Path) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or getattr(before, "st_file_attributes", 0) & 1024:
        raise ValueError("Links and special files are forbidden")
    fd = open_regular(path)
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or (before.st_ino, before.st_dev) != (opened.st_ino, opened.st_dev) or opened.st_size > MAX_FILE:
            raise ValueError("File changed or exceeded its size budget")
        data = source.read(MAX_FILE + 1)
        after = os.fstat(source.fileno())
        if len(data) > MAX_FILE or (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("File changed or exceeded its size budget")
        return data


class ArtifactStore:
    def __init__(self, storage: Path):
        self.root = storage / "artifacts"
        try:
            self.root.mkdir(parents=True, mode=0o2770)
            self.root.chmod(0o2770)
        except FileExistsError:
            pass

    def location(self, sha256: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{64}", sha256):
            raise ValueError("Invalid artifact hash")
        return self.root / sha256 / "input"

    def ingest(self, entries, *, kind="archive", source="upload", commit=None, visibility=None, max_total=MAX_TOTAL):
        with tempfile.TemporaryDirectory(prefix="ingest-", dir=self.root) as temp:
            stage = Path(temp) / "snapshot"
            target = stage / "input"
            target.mkdir(parents=True)
            files, seen, directories, total = [], set(), set(), 0
            for name, data, executable in entries:
                name = safe_path(name)
                if name.casefold() in seen:
                    raise ValueError("Duplicate or case-colliding artifact path")
                seen.add(name.casefold())
                parts = name.casefold().split("/")
                directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
                if len(seen) + len(directories) > MAX_ENTRIES:
                    raise ValueError("Artifact file and directory count limit exceeded")
                total += len(data)
                if len(files) >= MAX_FILES or len(data) > MAX_FILE or total > min(max_total, MAX_TOTAL):
                    raise ValueError("Artifact size or file-count limit exceeded")
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(data)
                files.append({"path": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "executable": bool(executable)})
            if not files:
                raise ValueError("Empty artifacts are not supported")
            files.sort(key=lambda row: row["path"])
            sha = digest(files)
            (stage / "manifest.json").write_text(canonical(files), encoding="utf-8")
            destination = self.root / sha
            publication = None
            try:
                if os.name == "nt":
                    # Windows preserves a private temporary directory's ACL on
                    # rename. Copy into a sibling first to inherit the artifact
                    # root's operator-configured reader permissions.
                    publication = self.root / ("publish-" + uuid4().hex)
                    shutil.copytree(stage, publication, copy_function=shutil.copyfile)
                    publication.rename(destination)
                else:
                    stage.rename(destination)
            except OSError:
                if not destination.is_dir():
                    raise
            finally:
                if publication is not None and publication.exists():
                    if publication.resolve().parent != self.root.resolve():
                        raise ValueError("Invalid publication staging directory")
                    shutil.rmtree(publication)
            artifact = Artifact(sha256=sha, files=files, kind=kind, source=source, commit=commit,
                                **({"visibility": visibility} if visibility else {}))
            self.verify(artifact)
            return artifact

    def verify(self, artifact: Artifact, root=None):
        if digest(artifact.files) != artifact.sha256:
            raise ValueError("Manifest identity mismatch")
        root = root or self.location(artifact.sha256)
        if root.is_symlink() or root.parent.is_symlink():
            raise ValueError("Artifact storage link")
        expected = {row["path"] for row in artifact.files}
        actual = set()
        for current, dirs, files in os.walk(root, followlinks=False):
            for name in dirs:
                info = (Path(current) / name).lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                    raise ValueError("Artifact storage link")
            for name in files:
                actual.add((Path(current) / name).relative_to(root).as_posix())
        if actual != expected:
            raise ValueError("Artifact contents changed")
        for row in artifact.files:
            data = regular_read(root / safe_path(row["path"]))
            if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ValueError("Artifact integrity verification failed")
        return root

    def local(self, source: Path, kind="skill"):
        source = source.absolute()
        def entries():
            if source.is_file():
                yield source.name, regular_read(source), False
                return
            count = 0
            for current, dirs, files in os.walk(source, followlinks=False):
                # Bound directory-only input too; links are rejected before exclusion.
                count += 1
                if count > MAX_FILES:
                    raise ValueError("Directory count limit")
                for name in dirs:
                    info = (Path(current) / name).lstat()
                    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                        raise ValueError("Directory links are forbidden")
                dirs[:] = sorted(d for d in dirs if d not in EXCLUDED)
                for name in sorted(files):
                    path = Path(current) / name
                    yield path.relative_to(source).as_posix(), regular_read(path), bool(path.stat().st_mode & 0o111)
        if source.is_symlink() or not source.exists():
            raise ValueError("Source must be a local regular file or directory")
        for parent in [source, *source.parents]:
            info = parent.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                raise ValueError("Source must not traverse a link")
        return self.ingest(entries(), kind=kind, source=source.name,
                           visibility="Local snapshot; .git, dependency environments and node_modules excluded. Working-tree bytes identified by hash; no commit identity asserted.")

    def archive(self, data: bytes, kind="archive", commit=None, source="upload", strip_root=False):
        if len(data) > MAX_ARCHIVE:
            raise ValueError("Compressed archive size limit")
        def entries():
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()
                if len(infos) > MAX_ENTRIES:
                    raise ValueError("Archive entry count limit")
                declared = 0
                roots = {item.filename.split("/")[0] for item in infos}
                if strip_root and len(roots) != 1:
                    raise ValueError("Repository archive must have one root")
                for item in infos:
                    safe_path(item.filename.rstrip("/"))
                    mode = item.external_attr >> 16
                    if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR) or item.flag_bits & 1:
                        raise ValueError("Archive links, devices and encrypted entries are forbidden")
                    if item.is_dir():
                        continue
                    declared += item.file_size
                    if item.file_size > MAX_FILE or declared > MAX_TOTAL or item.file_size > max(item.compress_size, 1) * 200:
                        raise ValueError("Archive expansion limit")
                    name = item.filename.partition("/")[2] if strip_root else item.filename
                    with archive.open(item) as stream:
                        content = stream.read(MAX_FILE + 1)
                    if len(content) != item.file_size:
                        raise ValueError("Archive size mismatch")
                    yield name, content, bool(mode & 0o111)
        return self.ingest(entries(), kind=kind, source=source, commit=commit)

    def document(self, body: dict, kind, name="catalog.json"):
        data = canonical(body).encode()
        return self.ingest([(name, data, False)], kind=kind, source="supplied-metadata",
                           visibility="Descriptions and annotations are untrusted declarations; remote implementation and dependencies are not visible.")
