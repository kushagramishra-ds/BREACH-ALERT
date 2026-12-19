"""Monitoring service: runs one scan through any BreachProvider.

Depends only on the provider interface (LookupResult), never on fixture or
wire-format fields. Scan rules (unverified skip, dedupe, failures never clear
exposures) are delegated to the tested pure logic in starter.core.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from backend.app.providers.base import BreachProvider, LookupOutcome, LookupRequest, LookupResult
from starter.core import BreachRecord, Exposure, ProviderResult, ScanResult, Watch, process_scan

_CATEGORY = {
    LookupOutcome.MATCH: "ok",
    LookupOutcome.NO_MATCH: "no_match",
    LookupOutcome.RATE_LIMITED: "rate_limited",
    LookupOutcome.UNAVAILABLE: "service_unavailable",
}


@dataclass(frozen=True)
class MonitoringScan:
    scan: ScanResult
    outcome: Optional[LookupOutcome]  # None when the provider was not called
    provider: Optional[str]
    detail: str = ""
    simulated: bool = False


def _to_core(result: LookupResult) -> ProviderResult:
    return ProviderResult(
        http_status=result.http_status or 0,
        breaches=[
            BreachRecord(b.name, b.breach_date, b.added_date, list(b.data_classes))
            for b in result.breaches
        ],
        retry_after_seconds=result.retry_after_seconds,
        # Auth/permission/malformed/timeout/upstream all become "error" for the
        # scan rules; the precise outcome is preserved on MonitoringScan.
        category=_CATEGORY.get(result.outcome, "error"),
    )


def run_scan(
    provider: BreachProvider,
    watch: Watch,
    known_exposures: Optional[list[Exposure]] = None,
    now: Optional[str] = None,
    consent_to_share_email: bool = False,
) -> MonitoringScan:
    # Unverified watches never reach the provider.
    if not watch.is_verified:
        empty = ProviderResult(http_status=0, breaches=[], category="error")
        return MonitoringScan(process_scan(watch, empty, known_exposures, now), None, None)

    result = provider.lookup(LookupRequest(watch_id=watch.id, email=watch.email, consent_to_share_email=consent_to_share_email))
    scan = process_scan(watch, _to_core(result), known_exposures, now)
    return MonitoringScan(scan, result.outcome, result.provider, result.detail, result.simulated)
