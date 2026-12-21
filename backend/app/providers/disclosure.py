"""User-facing privacy disclosure and attribution text for HIBP-backed features."""

HIBP_EMAIL_SHARING_DISCLOSURE = (
    "To check this address, BreachAlert sends the full email address to Have I Been Pwned "
    "(haveibeenpwned.com), a third-party service. This is not anonymous. "
    "You can turn this off at any time. Nothing is sent unless you opt in."
)

HIBP_NO_MATCH_NOTE = (
    "No publicly disclosable breach matched this address. "
    "This does not prove it has never appeared in a breach."
)

HIBP_ATTRIBUTION = {
    "text": "Breach data provided by Have I Been Pwned, licensed under CC BY 4.0.",
    "url": "https://haveibeenpwned.com",
}

SIMULATED_DATA_NOTICE = "Simulated data for development. These are not real breach results."
