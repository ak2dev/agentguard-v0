"""Operator-owned ingestion budgets, also advertised to the dashboard.

Upload limits do not override individual analyzer or sandbox resource limits.
Keep HTTP JSON below the browser's string limits, including base64/path overhead.
"""
MIB = 1024 * 1024
MAX_ARCHIVE = 256 * MIB
MAX_TOTAL = 512 * MIB
MAX_UPLOAD = 256 * MIB
MAX_FILE = 32 * MIB
MAX_FILES = 25000
MAX_ENTRIES = 50000
MAX_REQUEST = 448 * MIB
UPLOAD_TIMEOUT = 300


def public_limits():
    return {
        "maxFileBytes": MAX_FILE,
        "maxTotalBytes": MAX_UPLOAD,
        "maxFiles": MAX_FILES,
        "maxArchiveBytes": MAX_ARCHIVE,
        "maxExpandedBytes": MAX_TOTAL,
        "maxEntries": MAX_ENTRIES,
        "maxRequestBytes": MAX_REQUEST,
        "timeoutSeconds": UPLOAD_TIMEOUT,
    }
