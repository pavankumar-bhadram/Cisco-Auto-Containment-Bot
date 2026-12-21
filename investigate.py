"""
investigate.py - Domain Reputation Check via Cisco Umbrella Investigate API.
సిస్కో అంబ్రెల్లా ఇన్వెస్టిగేట్ API ద్వారా డొమైన్ ప్రమాదకరమా కాదా అని తనిఖీ చేసే మాడ్యూల్.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import requests

import config

_STATUS_LABELS: dict[int, tuple[str, bool]] = {
    -1: ("🚨 MALICIOUS (Status: -1) - ప్రమాదకరమైన డొమైన్ గుర్తించబడింది!", True),
    0: ("⚠️ UNCATEGORIZED (Status: 0) - వర్గీకరించబడని డొమైన్ (Safe గా పరిగణిస్తున్నాము)", False),
    1: ("✅ BENIGN / SAFE (Status: 1) - సురక్షితమైన డొమైన్", False),
}


def _extract_domain_status(payload: Any, domain: str) -> int | None:
    """Extract numeric categorization status from Umbrella Investigate JSON response."""
    if not isinstance(payload, dict):
        return None

    # సాధారణంగా Umbrella API డొమైన్ పేరును key గా పంపుతుంది; లేకుంటే నేరుగా status చూస్తాము
    # Umbrella typically keys the response by domain name; fall back to flat object or case-insensitive match
    if "status" in payload and isinstance(payload["status"], int):
        return payload["status"]

    domain_entry = payload.get(domain)
    if domain_entry is None:
        lowered = domain.lower()
        for key, value in payload.items():
            if isinstance(key, str) and key.lower() == lowered:
                domain_entry = value
                break

    if isinstance(domain_entry, dict):
        status = domain_entry.get("status")
        if isinstance(status, int):
            return status

    return None


def _simulate_investigation(domain: str) -> bool:
    """Simulate Umbrella Investigate API response for Demo Mode or missing API keys.
    డెమో మోడ్ లో లేదా API కీ లేనప్పుడు డొమైన్ తనిఖీని సిమ్యులేట్ చేస్తుంది.
    """
    time.sleep(1)  # నిజమైన API కాల్ లాగా కనిపించడానికి 1 సెకను విరామం (1 sec delay for realistic demo)
    normalized = domain.lower()
    is_malicious = (
        normalized == "internetbadguys.com"
        or "evil" in normalized
        or "phish" in normalized
    )

    if is_malicious:
        print(f"🚨 [DEMO] Domain '{domain}' reputation: MALICIOUS (Status: -1)")
        return True

    print(f"✅ [DEMO] Domain '{domain}' reputation: BENIGN / SAFE (Status: 1)")
    return False


def check_domain_threat(domain: str) -> bool:
    """Check whether a domain is malicious using Cisco Umbrella Investigate API.

    Args:
        domain: Target domain name (e.g., "internetbadguys.com").

    Returns:
        True if the domain is malicious (status == -1), False otherwise.
    """
    clean_domain = domain.strip()
    if not clean_domain:
        config.LOGGER.error("Empty domain provided to check_domain_threat.")
        print("❌ Invalid input: Domain name cannot be empty.")
        return False

    # DEMO_MODE ఆన్ లో ఉన్నా లేదా API కీ లేకపోయినా సిమ్యులేషన్ వాడుతాము
    # Use simulation when DEMO_MODE is active or Umbrella Investigate API key is missing
    if config.DEMO_MODE or config.is_missing_secret(config.UMBRELLA_API_KEY):
        reason = (
            "DEMO_MODE enabled"
            if config.DEMO_MODE
            else "UMBRELLA_API_KEY missing/placeholder"
        )
        config.LOGGER.info("Simulating Umbrella Investigate check (%s) for %s", reason, clean_domain)
        return _simulate_investigation(clean_domain)

    url = config.UMBRELLA_INVESTIGATE_URL.format(domain=quote(clean_domain, safe=""))
    headers = {
        "Authorization": f"Bearer {config.UMBRELLA_API_KEY}",
        "Accept": "application/json",
    }

    try:
        config.LOGGER.info("Querying Cisco Umbrella Investigate for domain: %s", clean_domain)
        response = requests.get(url, headers=headers, timeout=config.REQUEST_TIMEOUT)
        response.raise_for_status()
        payload = response.json()
    except requests.exceptions.Timeout:
        config.LOGGER.error("Umbrella Investigate API timed out after %ss.", config.REQUEST_TIMEOUT)
        print(f"⏱️ Investigation timed out for '{clean_domain}'.")
        return False
    except requests.exceptions.RequestException as exc:
        config.LOGGER.error("Umbrella Investigate API request failed: %s", config.sanitize_error_text(str(exc)))
        print(f"❌ Umbrella Investigate API error for '{clean_domain}'. Check logs/credentials.")
        return False
    except ValueError as exc:
        config.LOGGER.error("Invalid JSON returned by Umbrella Investigate: %s", exc)
        print(f"❌ Invalid JSON response received for '{clean_domain}'.")
        return False

    status = _extract_domain_status(payload, clean_domain)
    if status in _STATUS_LABELS:
        message, is_malicious = _STATUS_LABELS[status]
        print(f"{message} [{clean_domain}]")
        return is_malicious

    config.LOGGER.warning("Unexpected Investigate status '%s' for domain '%s'", status, clean_domain)
    print(f"❓ Unknown reputation status ({status}) for '{clean_domain}'. Treating as safe.")
    return False
