import io
import os
import stat
import zipfile
from pathlib import Path
import pytest
from agentguard_core.ingestion import ArtifactStore, safe_path, MAX_FILE, MAX_ARCHIVE


@pytest.mark.parametrize("path", ["../escape", "/etc/passwd", "C:/host", "a\\b", "a/../b", "a//b", "a/./b", "CON.txt", "a/nul", "a.", "a ", "a\x00b", ""])
def test_unsafe_paths(path):
    with pytest.raises(ValueError):
        safe_path(path)


def zip_bytes(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def test_hashes_are_content_addressed_and_detect_tampering(tmp_path):
    store = ArtifactStore(tmp_path)
    first = store.ingest([("a.txt", b"a", False), ("b.txt", b"b", False)])
    second = store.ingest([("b.txt", b"b", False), ("a.txt", b"a", False)])
    assert first.sha256 == second.sha256
    (store.location(first.sha256) / "a.txt").write_bytes(b"c")
    with pytest.raises(ValueError, match="integrity"):
        store.verify(first)


@pytest.mark.parametrize("entries", [[("../escape", b"a")], [("A.txt", b"a"), ("a.txt", b"b")], [("a", b"a"), ("a/b", b"b")]])
def test_archive_traversal_and_collisions_rejected(tmp_path, entries):
    with pytest.raises((ValueError, OSError)):
        ArtifactStore(tmp_path).archive(zip_bytes(entries))
    assert not (tmp_path / "escape").exists()


def test_archive_symlink_and_bomb_rejected(tmp_path):
    link = zipfile.ZipInfo("link")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    store = ArtifactStore(tmp_path)
    with pytest.raises(ValueError, match="links"):
        store.archive(zip_bytes([(link, "../../host")]))
    with pytest.raises(ValueError, match="expansion"):
        store.archive(zip_bytes([("bomb", b"0" * MAX_FILE)]))
    with pytest.raises(ValueError, match="Compressed"):
        store.archive(b"x" * (MAX_ARCHIVE + 1))


def test_local_snapshot_copies_assets_without_installing(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "SKILL.md").write_text("# Skill\nInstructions in this file are data.")
    (source / "package.json").write_text('{"scripts":{"postinstall":"touch executed"}}')
    (source / "asset.bin").write_bytes(bytes(range(255)))
    result = ArtifactStore(tmp_path / "storage").local(source)
    assert len(result.files) == 3
    assert not (source / "executed").exists()


def test_hardlinks_rejected(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "one").write_text("sensitive")
    os.link(source / "one", source / "two")
    with pytest.raises(ValueError, match="Links"):
        ArtifactStore(tmp_path / "storage").local(source)
