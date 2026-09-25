"""Exercise an installed Bandit adapter using the repository's synthetic fixtures."""
import importlib.metadata
import json
import os
from pathlib import Path
import sys
from agentguard_core.contracts import digest
from agentguard_core.benchmark import benchmark
from agentguard_core.settings import Settings

root = Path(__file__).resolve().parents[1]
work = root / "work/adapter-smoke"
work.mkdir(parents=True, exist_ok=True)
binary = Path(sys.prefix) / ("Scripts/bandit.exe" if os.name == "nt" else "bin/bandit")
rules = work / "bandit.yaml"
rules.write_text("{}\n")
runtime = []
for package in ("bandit", "stevedore", "PyYAML", "rich", "markdown-it-py", "mdurl", "Pygments", "colorama"):
    distribution = importlib.metadata.distribution(package)
    for item in distribution.files:
        path = Path(distribution.locate_file(item)).resolve()
        if path.is_file() and path.suffix != ".pyc":
            runtime.append({"path":str(path), "sha256":digest(path.read_bytes())})
manifest = work / "scanners.json"
manifest.write_text(json.dumps({"bandit":{"version":importlib.metadata.version("bandit"),
    "executable":str(binary), "sha256":digest(binary.read_bytes()), "rules":str(rules),
    "rules_sha256":digest(rules.read_bytes()), "runtime_files":runtime}}))
os.environ["AGENTGUARD_SCANNERS"] = str(manifest)
result = benchmark(json.loads((root / "examples/core-benchmark.json").read_text()), Settings.load(), ["agentguard", "bandit", "cisco-skill", "cisco-mcp"])
(work / "result.json").write_text(json.dumps(result, indent=2))
for run in result["results"]:
    print(run["case"], run["analyzer"], run["status"], run["findings"])
bandit = [row for row in result["results"] if row["analyzer"] == "bandit"]
assert all(row["status"] in ("completed", "unsupported") for row in bandit)
assert sum(row["status"] == "completed" for row in bandit) == 2
assert any(row["findings"] for row in bandit)
