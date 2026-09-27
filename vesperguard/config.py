from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database: Path = Path("data/vesperguard.db")
    interface: str | None = None
    enable_latency: bool = False
    latency_interval: float = 10.0
