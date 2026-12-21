"""
config.py - Configuration & Environment Loader for Cisco Auto-Containment.
సిస్కో ఆటో-కంటైన్మెంట్ కోసం కాన్ఫిగరేషన్ మరియు ఎన్విరాన్మెంట్ లోడర్.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

# ప్రాజెక్ట్ రూట్ డైరెక్టరీ నుండి .env ఫైల్ లోడ్ చేయడం (Load .env from project root)
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env")


def configure_console_utf8() -> None:
    """Ensure Windows terminal stdout/stderr support UTF-8 emojis without crashing.
    విండోస్ కన్సోల్ లో ఎమోజీలు మరియు తెలుగు టెక్స్ట్ ఎర్రర్ లేకుండా ప్రింట్ అవ్వడానికి UTF-8 సెట్ చేస్తుంది.
    """
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


configure_console_utf8()


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure application-wide logger once and return the project logger.
    లాగింగ్ సెటప్ చేసి ప్రాజెక్ట్ లాగర్ ని రిటర్న్ చేస్తుంది.
    """
    logger = logging.getLogger("cisco_auto_containment")
    if not logger.handlers:
        handler = logging.StreamHandler(stream=sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


LOGGER = setup_logging()


def _parse_bool(value: str | None, default: bool = True) -> bool:
    """Convert an environment string to boolean safely."""
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"true", "1", "yes", "on"}


# .env నుండి రహస్య API కీలను చదవడం (Read API secrets from environment variables)
UMBRELLA_API_KEY: str = os.getenv("UMBRELLA_API_KEY", "").strip()
UMBRELLA_ENFORCE_KEY: str = os.getenv("UMBRELLA_ENFORCE_KEY", "").strip()
AMP_CLIENT_ID: str = os.getenv("AMP_CLIENT_ID", "").strip()
AMP_API_KEY: str = os.getenv("AMP_API_KEY", "").strip()
SLACK_WEBHOOK_URL: str = os.getenv("SLACK_WEBHOOK_URL", "").strip()
DEMO_MODE: bool = _parse_bool(os.getenv("DEMO_MODE"), default=True)

# API ఎండ్ పాయింట్లు మరియు కాన్స్టంట్లు (API endpoints and operational constants)
UMBRELLA_INVESTIGATE_URL: str = (
    "https://investigate.api.umbrella.com/domains/categorization/{domain}"
)
UMBRELLA_ENFORCE_URL: str = "https://s-platform.api.opendns.com/1.0/events"
AMP_ISOLATION_URL: str = (
    "https://api.amp.cisco.com/v1/computers/{connector_guid}/isolation"
)

REQUEST_TIMEOUT: int = 10  # సెకన్లలో HTTP టైమ్ అవుట్ (HTTP timeout in seconds)
ENFORCE_PROTOCOL_VERSION: str = "1.0a"
ENFORCE_PROVIDER_NAME: str = "Security Platform"
ENFORCE_EVENT_SEVERITY: str = "high"
ENFORCE_EVENT_TYPE: str = "threatIntelligence"

AMP_ISOLATION_COMMENT: str = "Auto-isolated by SOC Bot"
AMP_UNLOCK_CODE: str = "SOC2025"

DEFAULT_DOMAIN: str = "internetbadguys.com"
DEFAULT_GUID: str = "TEST-GUID-123"

_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "",
        "your_key_here",
        "your_client_id_here",
        "your_api_key_here",
        "https://hooks.slack.com/services/xxx/yyy/zzz",
    }
)


def is_missing_secret(value: str | None) -> bool:
    """Return True if a secret is empty or still set to an .env.example placeholder.
    సీక్రెట్ కీ ఖాళీగా ఉన్నా లేదా డమ్మీ ప్లేస్ హోల్డర్ గా ఉన్నా True ఇస్తుంది.
    """
    if not value:
        return True
    return value.strip() in _PLACEHOLDER_VALUES


def sanitize_error_text(message: str) -> str:
    """Mask configured secrets before printing or logging error messages.
    ఎర్రర్ మెసేజ్ లలో రహస్య కీలు బయటపడకుండా దాచిపెడుతుంది.
    """
    sanitized = message
    for secret in (
        UMBRELLA_API_KEY,
        UMBRELLA_ENFORCE_KEY,
        AMP_CLIENT_ID,
        AMP_API_KEY,
        SLACK_WEBHOOK_URL,
    ):
        if secret and not is_missing_secret(secret):
            sanitized = sanitized.replace(secret, "***REDACTED***")
    return sanitized
