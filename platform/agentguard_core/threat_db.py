"""Operator-only feed updates; scans consume immutable, verified offline snapshots."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import shutil
import stat
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from contextlib import closing
from uuid import uuid4
from .contracts import canonical, digest, utcnow
from .network import validate_url, PinnedHTTPS

SOURCES = {
    "npm": "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip",
    "PyPI": "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
    "cisa-kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
MAX_ZIP = 384 * 1024 * 1024
MAX_EXPANDED = 3 * 1024 * 1024 * 1024
MAX_RECORD = 8 * 1024 * 1024
MAX_RECORDS = 750000
MAX_AGE_HOURS = 24


def file_hash(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Threat snapshot must be a regular file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalized_name(name, ecosystem):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def download(url, destination, maximum):
    hosts = ("storage.googleapis.com", "www.cisa.gov", "raw.githubusercontent.com")
    parsed, addresses = validate_url(url, hosts)
    connection = PinnedHTTPS(parsed.hostname, addresses[0], 30)
    started, total = time.monotonic(), 0
    try:
        connection.request("GET", parsed.path, headers={"Accept-Encoding":"identity", "User-Agent":"AgentGuard-feed-updater/1.0"})
        response = connection.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("Feed request rejected; redirects and encoded bodies are forbidden")
        length = response.getheader("Content-Length")
        if length and (not length.isdecimal() or int(length) > maximum):
            raise ValueError("Feed download size limit")
        with destination.open("xb") as output:
            while chunk := response.read1(1024 * 1024):
                total += len(chunk)
                if total > maximum or time.monotonic() - started > 900:
                    raise ValueError("Feed size/time limit")
                output.write(chunk)
        if length and total != int(length):
            raise ValueError("Truncated feed download")
        return {"url":url, "bytes":total, "sha256":file_hash(destination),
                "last_modified":response.getheader("Last-Modified"), "etag":response.getheader("ETag")}
    finally:
        connection.close()


def create_tables(connection):
    connection.executescript("""
        CREATE TABLE advisory(id TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE TABLE affected(advisory_id TEXT, ecosystem TEXT, name TEXT, body TEXT NOT NULL);
        CREATE INDEX package_lookup ON affected(ecosystem,name);
        CREATE TABLE kev(cve TEXT PRIMARY KEY, body TEXT NOT NULL);
    """)


def import_osv(connection, archive_path, ecosystem):
    count, withdrawn, total = 0, 0, 0
    with zipfile.ZipFile(archive_path) as archive:
        if not 1 <= len(archive.infolist()) <= MAX_RECORDS:
            raise ValueError("Feed entry count limit")
        seen = set()
        for info in archive.infolist():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}\.json", info.filename) or info.filename in seen:
                raise ValueError("Unsafe or duplicate feed entry")
            seen.add(info.filename)
            mode = info.external_attr >> 16
            total += info.file_size
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG) or info.flag_bits & 1 or info.file_size > MAX_RECORD or total > MAX_EXPANDED or info.file_size > max(info.compress_size,1)*1000:
                raise ValueError("Feed expansion or entry type limit")
            with archive.open(info) as stream:
                raw = stream.read(MAX_RECORD + 1)
            if len(raw) != info.file_size:
                raise ValueError("Truncated feed record")
            record = json.loads(raw)
            if not isinstance(record, dict) or record.get("id") != info.filename[:-5] or not isinstance(record.get("modified"), str):
                raise ValueError("Invalid OSV record identity")
            count += 1
            if record.get("withdrawn"):
                withdrawn += 1
                continue
            affected = record.get("affected", [])
            if not isinstance(affected, list) or len(affected) > 10000:
                raise ValueError("Invalid affected package list")
            body = {key:record[key] for key in ("id", "modified", "published", "aliases", "summary", "database_specific", "severity") if key in record}
            connection.execute("INSERT OR IGNORE INTO advisory VALUES (?,?)", (record["id"], canonical(body)))
            for item in affected:
                package = item.get("package", {})
                if package.get("ecosystem") != ecosystem:
                    continue
                name = package.get("name")
                if not isinstance(name, str) or not 1 <= len(name) <= 214:
                    raise ValueError("Invalid feed package name")
                connection.execute("INSERT INTO affected VALUES (?,?,?,?)", (record["id"], ecosystem, normalized_name(name,ecosystem), canonical(item)))
    return {"records":count, "withdrawn":withdrawn}


def import_kev(connection, path):
    data = json.loads(path.read_bytes())
    rows = data.get("vulnerabilities")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 50000 or data.get("count") != len(rows):
        raise ValueError("Invalid KEV catalog count")
    for row in rows:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", row.get("cveID", "")):
            raise ValueError("Invalid KEV CVE")
        selected = {key:row.get(key) for key in ("cveID", "dateAdded", "knownRansomwareCampaignUse", "requiredAction")}
        connection.execute("INSERT INTO kev VALUES (?,?)", (row["cveID"],canonical(selected)))
    return {"records":len(rows), "catalog_version":data.get("catalogVersion"), "date_released":data.get("dateReleased")}


def update_database(root: Path, progress=print):
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="update-", dir=root) as temporary:
        stage = Path(temporary)
        database = stage / "database.sqlite"
        sources, counts = {}, {}
        with closing(sqlite3.connect(database)) as connection:
            create_tables(connection)
            for ecosystem in ("npm", "PyPI"):
                progress("Downloading and indexing OSV " + ecosystem + "...")
                archive = stage / (ecosystem + ".zip")
                sources[ecosystem] = download(SOURCES[ecosystem], archive, MAX_ZIP)
                counts[ecosystem] = import_osv(connection, archive, ecosystem)
            progress("Downloading CISA Known Exploited Vulnerabilities...")
            kev = stage / "kev.json"
            try:
                sources["cisa-kev"] = download(SOURCES["cisa-kev"], kev, 16*1024*1024)
            except (OSError, ValueError):
                # CISA's official mirror is the only allowed fallback.
                mirror = stage / "kev-mirror.json"
                sources["cisa-kev"] = download(KEV_MIRROR, mirror, 16*1024*1024)
                sources["cisa-kev"]["fallback_from"] = SOURCES["cisa-kev"]
                kev = mirror
            counts["cisa-kev"] = import_kev(connection, kev)
            connection.commit()
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Threat database integrity check failed")
        manifest = {"schema_version":1, "fetched_at":utcnow(), "ecosystems":["npm","PyPI"],
            "sources":sources, "counts":counts, "database_sha256":file_hash(database),
            "license_notice":"OSV aggregates sources under their respective licenses, including CC-BY 4.0; CISA KEV is CC0. See docs/THREAT_DATABASE.md."}
        snapshot = digest(manifest)
        destination = root / snapshot
        destination.mkdir()
        # Copy into the published directory so its access permissions are inherited
        # from the shared database root, not the updater's private temporary folder.
        shutil.copyfile(database, destination / "database.sqlite")
        (destination / "manifest.json").write_text(canonical(manifest), encoding="utf-8")
        pointer = root / (".current-" + uuid4().hex + ".json")
        try:
            # The pointer must also inherit the reader-accessible root permissions.
            with pointer.open("x", encoding="utf-8") as output:
                output.write(canonical({"snapshot_id":snapshot}))
            pointer.replace(root / "current.json")  # Publish only after every source validates.
        finally:
            pointer.unlink(missing_ok=True)
        return {"snapshot_id":snapshot, "manifest":manifest}


def current_snapshot(root):
    path = root / "current.json"
    if not path.exists():
        return None
    if path.is_symlink() or path.stat().st_size > 1024:
        raise ValueError("Invalid threat database pointer")
    snapshot = json.loads(path.read_bytes())["snapshot_id"]
    if not re.fullmatch(r"[a-f0-9]{64}", snapshot):
        raise ValueError("Invalid snapshot identity")
    return snapshot


def read_manifest(root, snapshot, verify_database=False):
    if not isinstance(snapshot, str) or not re.fullmatch(r"[a-f0-9]{64}", snapshot):
        raise ValueError("Invalid snapshot identity")
    directory = root / snapshot
    path = directory / "manifest.json"
    if root.is_symlink() or directory.is_symlink() or path.is_symlink() or path.stat().st_size > 65536:
        raise ValueError("Invalid snapshot path or manifest")
    manifest = json.loads(path.read_bytes())
    if digest(manifest) != snapshot or manifest.get("schema_version") != 1:
        raise ValueError("Threat snapshot manifest changed")
    if verify_database and file_hash(directory / "database.sqlite") != manifest["database_sha256"]:
        raise ValueError("Threat database hash mismatch")
    return manifest


def database_status(root):
    try:
        snapshot = current_snapshot(root)
        if not snapshot:
            return {"status":"missing", "instruction":"Run agentguard-core threat-update"}
        manifest = read_manifest(root, snapshot)
        age = (datetime.now(timezone.utc)-datetime.fromisoformat(manifest["fetched_at"])).total_seconds()/3600
        return {"status":"current" if 0 <= age <= MAX_AGE_HOURS else "stale", "snapshot_id":snapshot,
                "age_hours":round(age,2), "manifest":manifest}
    except (ValueError, OSError, KeyError, TypeError):
        return {"status":"invalid", "instruction":"Verify storage and run agentguard-core threat-update"}
