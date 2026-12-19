"""Plain-text email/SMS rendering. Text only (no HTML), so no markup injection."""

from __future__ import annotations

from typing import Iterable

from backend.app.schemas.watches import mask_email
from backend.app.services.recommendations import Recommendation

ATTRIBUTION = "Breach data: Have I Been Pwned (https://haveibeenpwned.com), CC BY 4.0."
SIMULATED = "NOTICE: this is simulated development data, not a real breach result."


def render_email(
    breach_name: str, watched_email: str, data_classes: Iterable[str],
    recs: Iterable[Recommendation], *, provider: str, simulated: bool,
) -> tuple[str, str]:
    classes = ", ".join(data_classes) or "not specified"
    lines = [
        f"A breach report that lists {watched_email and mask_email(watched_email)} was found: {breach_name}.",
        "",
        f"Types of data the report says were exposed in that incident: {classes}.",
        "This does not show that your data was misused. It means you may want to take precautions.",
        "",
        "Suggested next steps:",
    ]
    for i, r in enumerate(recs, 1):
        lines.append(f"{i}. {r.title}")
        lines.extend(f"   - {s}" for s in r.steps)
    lines += ["", ATTRIBUTION if provider == "hibp" else f"Source: {provider}."]
    if simulated:
        lines += ["", SIMULATED]
    subject = f"BreachAlert: {breach_name} lists a watched address"
    return (f"[SIMULATED] {subject}" if simulated else subject), "\n".join(lines)


def render_sms(breach_name: str, watched_email: str, *, simulated: bool) -> str:
    tag = "[SIMULATED] " if simulated else ""
    return f"{tag}BreachAlert: {mask_email(watched_email)} appears in the {breach_name} breach report. Check your email for steps."
