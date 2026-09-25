"""Reject mutable deployment references before a build or compose invocation."""
import os
import re
import sys

names = ("AGENTGUARD_CORE_IMAGE", "AGENTGUARD_OPA_IMAGE", "AGENTGUARD_REDIS_IMAGE", "AGENTGUARD_POSTGRES_IMAGE")
invalid = [name for name in names if not re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}", os.getenv(name, ""))]
if invalid:
    sys.exit("Missing immutable image references: " + ", ".join(invalid))
print("All deployment images are digest-pinned.")
