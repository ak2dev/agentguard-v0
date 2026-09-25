import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url: str
    storage: Path
    repo_root: Path
    redis_url: str | None = None
    opa_url: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwt_public_key: str | None = None
    live_hosts: tuple[str, ...] = ()

    @classmethod
    def load(cls):
        storage = Path(os.getenv("AGENTGUARD_STORAGE", ".agentguard-core")).resolve()
        return cls(os.getenv("AGENTGUARD_DATABASE_URL", f"sqlite:///{storage / 'core.db'}"), storage,
                   Path(os.getenv("AGENTGUARD_REPO_ROOT", Path(__file__).resolve().parents[2])).resolve(),
                   os.getenv("AGENTGUARD_REDIS_URL"), os.getenv("AGENTGUARD_OPA_URL"),
                   os.getenv("AGENTGUARD_JWT_ISSUER"), os.getenv("AGENTGUARD_JWT_AUDIENCE"),
                   os.getenv("AGENTGUARD_JWT_PUBLIC_KEY"),
                   tuple(x.strip() for x in os.getenv("AGENTGUARD_LIVE_HOSTS", "").split(",") if x.strip()))
