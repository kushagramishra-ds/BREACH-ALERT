"""Offline student scaffold. No networking or service startup."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]


def load_fixture(relative_path: str) -> Any:
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text


# ---------------------------------------------------------------------------
# Domain model (contract-aligned, no network, no secrets in logs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Watch:
    """Contract shape: {id, user_id, email, verified_at}.

    verified_at is None in the offline scaffold (not invented); the fixture
    boolean `verified` drives eligibility via the `verified` field.
    """
    id: str
    user_id: str
    email: str
    verified_at: Optional[str]  # None in offline scaffold; set on real verification
    verified: bool  # fixture-only eligibility flag

    @property
    def is_verified(self) -> bool:
        return self.verified


@dataclass(frozen=True)
class BreachRecord:
    """Normalized provider breach metadata.

    breach_date and added_date are preserved separately from provider values;
    first_seen_at lives on Exposure and is set by BreachAlert at processing time.
    """
    name: str
    breach_date: Optional[str]
    added_date: Optional[str]
    data_classes: list[str]


@dataclass(frozen=True)
class ProviderResult:
    """Normalized provider response envelope."""
    http_status: int
    breaches: list[BreachRecord]
    retry_after_seconds: Optional[int] = None
    category: str = "ok"  # ok | no_match | rate_limited | service_unavailable | error


@dataclass(frozen=True)
class Exposure:
    """Contract shape: {watch_id, breach_name, first_seen_at}.

    first_seen_at is when BreachAlert first observed the watch/breach pair,
    not the provider's BreachDate or AddedDate.
    """
    watch_id: str
    breach_name: str
    first_seen_at: str


@dataclass(frozen=True)
class ScanResult:
    watch_id: str
    status: str  # scanned | skipped_unverified | no_match | rate_limited | service_unavailable | error
    breaches: list[BreachRecord]
    new_exposures: list[Exposure]
    duplicate_exposures: list[Exposure]
    retry_after_seconds: Optional[int] = None
    scan_time: Optional[str] = None
    processing_time: Optional[str] = None


# ---------------------------------------------------------------------------
# Fixture parsing
# ---------------------------------------------------------------------------


def parse_watch(record: dict[str, Any]) -> Watch:
    """Validate and normalize a watched_emails.json record.

    The fixture uses boolean `verified`; this maps to eligibility without
    inventing a verified_at timestamp (verified_at is set only on real
    verification, outside this offline scaffold).
    """
    if not isinstance(record, dict):
        raise ValueError("watch record must be a JSON object")

    watch_id = record.get("id")
    user_id = record.get("user_id")
    email = record.get("email")
    verified = bool(record.get("verified", False))

    if not watch_id or not isinstance(watch_id, str):
        raise ValueError("watch record missing valid 'id'")
    if not user_id or not isinstance(user_id, str):
        raise ValueError("watch record missing valid 'user_id'")
    if not email or not isinstance(email, str) or "@" not in email:
        raise ValueError("watch record missing valid 'email'")

    return Watch(
        id=watch_id,
        user_id=user_id,
        email=email,
        verified_at=None,
        verified=verified,
    )


def parse_provider_response(record: dict[str, Any]) -> ProviderResult:
    """Validate and normalize a provider_responses.json envelope.

    Maps HTTP 200/404/429/503 into stable internal categories per the adapter
    contract. 404 is a provider-specific no-public-match outcome only.
    """
    if not isinstance(record, dict):
        raise ValueError("provider response must be a JSON object")

    http_status = record.get("http_status")
    if not isinstance(http_status, int):
        raise ValueError("provider response missing valid 'http_status'")

    breaches_raw = record.get("breaches", [])
    if not isinstance(breaches_raw, list):
        raise ValueError("provider response 'breaches' must be a list")

    breaches = [_parse_breach(b) for b in breaches_raw]

    retry_after = record.get("retry_after_seconds")
    if retry_after is not None and (not isinstance(retry_after, int) or retry_after < 0):
        raise ValueError("provider response 'retry_after_seconds' must be a non-negative integer")

    return ProviderResult(
        http_status=http_status,
        breaches=breaches,
        retry_after_seconds=retry_after,
        category=_categorize(http_status),
    )


def _parse_breach(record: Any) -> BreachRecord:
    if not isinstance(record, dict):
        raise ValueError("breach entry must be a JSON object")
    name = record.get("Name")
    if not name or not isinstance(name, str):
        raise ValueError("breach entry missing valid 'Name'")
    return BreachRecord(
        name=name,
        breach_date=record.get("BreachDate"),
        added_date=record.get("AddedDate"),
        data_classes=list(record.get("DataClasses", [])),
    )


def _categorize(http_status: int) -> str:
    if http_status == 200:
        return "ok"
    if http_status == 404:
        return "no_match"
    if http_status == 429:
        return "rate_limited"
    if http_status == 503:
        return "service_unavailable"
    return "error"


# ---------------------------------------------------------------------------
# Scan processing (pure, deterministic, offline)
# ---------------------------------------------------------------------------


def process_scan(
    watch: Watch,
    provider_result: ProviderResult,
    known_exposures: Optional[list[Exposure]] = None,
    now: Optional[str] = None,
) -> ScanResult:
    """Combine a watch and a provider result into a normalized scan outcome.

    Rules:
    - Unverified watches are never scanned (no provider call, no exposure).
    - 404 => no_match: no exposures, no alert.
    - 429 => rate_limited: carries provider retry_after_seconds.
    - 503 => service_unavailable: bounded retry is the caller's concern.
    - Failed scans never clear existing exposure state.
    - (watch_id, breach_name) is unique: repeats are duplicates, not new alerts.
    """
    now = now or _now_utc()
    known_exposures = list(known_exposures or [])
    known_keys = {(e.watch_id, e.breach_name) for e in known_exposures}

    # Acceptance: unverified address not scanned.
    if not watch.is_verified:
        return ScanResult(
            watch_id=watch.id,
            status="skipped_unverified",
            breaches=[],
            new_exposures=[],
            duplicate_exposures=[],
            scan_time=now,
            processing_time=now,
        )

    # Provider-level outcomes: no breach data, no new exposures.
    if provider_result.category == "rate_limited":
        return ScanResult(
            watch_id=watch.id,
            status="rate_limited",
            breaches=[],
            new_exposures=[],
            duplicate_exposures=[],
            retry_after_seconds=provider_result.retry_after_seconds,
            scan_time=now,
            processing_time=now,
        )
    if provider_result.category == "service_unavailable":
        return ScanResult(
            watch_id=watch.id,
            status="service_unavailable",
            breaches=[],
            new_exposures=[],
            duplicate_exposures=[],
            scan_time=now,
            processing_time=now,
        )
    if provider_result.category == "error":
        return ScanResult(
            watch_id=watch.id,
            status="error",
            breaches=[],
            new_exposures=[],
            duplicate_exposures=[],
            scan_time=now,
            processing_time=now,
        )

    # 200 (ok) or 404 (no_match): normalize breaches, compute exposures.
    new_exposures: list[Exposure] = []
    duplicate_exposures: list[Exposure] = []

    for breach in provider_result.breaches:
        key = (watch.id, breach.name)
        if key in known_keys:
            existing = next(
                e for e in known_exposures
                if e.watch_id == watch.id and e.breach_name == breach.name
            )
            duplicate_exposures.append(
                Exposure(watch_id=watch.id, breach_name=breach.name, first_seen_at=existing.first_seen_at)
            )
        else:
            new_exposures.append(
                Exposure(watch_id=watch.id, breach_name=breach.name, first_seen_at=now)
            )

    status = "scanned" if provider_result.breaches else "no_match"

    return ScanResult(
        watch_id=watch.id,
        status=status,
        breaches=provider_result.breaches,
        new_exposures=new_exposures,
        duplicate_exposures=duplicate_exposures,
        scan_time=now,
        processing_time=now,
    )


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Legacy entry point: validate and transform a single fixture record
# ---------------------------------------------------------------------------


def process_record(record: dict[str, Any]) -> Any:
    """Validate and transform a single fixture record.

    Dispatches to watch or provider-response parsing based on record shape.
    Raises ValueError for invalid input. Pure: no network, no secrets logged.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")

    if "http_status" in record:
        return parse_provider_response(record)

    if any(k in record for k in ("id", "user_id", "email")):
        return parse_watch(record)

    raise ValueError("record is neither a watch record nor a provider response")
