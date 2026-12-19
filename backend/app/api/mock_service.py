"""In-memory mock service for Milestone 3 scaffolding.

Holds fixture-loaded watches and responses so /api/v1 routes can be
exercised without DB/Redis. Real persistence lands in Milestone 4.
"""

from __future__ import annotations

from datetime import UTC, datetime

# Imported deliberately as adapter; backend is authoritative for persistence later.
from starter.core import parse_watch, parse_provider_response, Watch, ProviderResult


class MockService:
    def __init__(self) -> None:
        self.watches: list[Watch] = []
        self.provider_responses: list[ProviderResult] = []
        self.plan: str = "free"
        self.created_at: datetime = datetime.now(UTC)
        self.watch_created_at: dict[str, datetime] = {}
        self.scans: list[dict] = []
        self.exposures: list[dict] = []

    def seed(self, watches_raw: list, responses_raw: list) -> None:
        self.watches = [parse_watch(w) for w in watches_raw]
        self.provider_responses = [parse_provider_response(r) for r in responses_raw]
        for _i, w in enumerate(self.watches):
            # simple deterministic created timestamps
            self.watch_created_at[w.id] = self.created_at
