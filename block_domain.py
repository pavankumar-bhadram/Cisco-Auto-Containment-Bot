"""
block_domain.py - Domain Blocking via Cisco Umbrella Enforcement API.
సిస్కో అంబ్రెల్లా ఎన్ఫోర్స్మెంట్ API ద్వారా హానికరమైన డొమైన్ ని బ్లాక్ చేసే మాడ్యూల్.
"""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

import requests

import config


def _build_enforcement_payload(domain: str) -> dict[str, str]:
    """Construct the Cisco Umbrella Enforcement API event JSON payload.
    సిస్కో అంబ్రెల్లా ఎన్ఫోర్స్మెంట్ API కోసం అవసరమైన JSON పేలోడ్ తయారు చేస్తుంది.
    """
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0Z")
    return {
        "alertTime": timestamp_utc,
        "deviceId": str(uuid.uuid4()),
        "deviceVersion": "1.0",
        "dstDomain": domain,
        "dstUrl": f"http://{domain}/",
        "eventTime": timestamp_utc,
        "protocolVersion": config.ENFORCE_PROTOCOL_VERSION,
        "providerName": config.ENFORCE_PROVIDER_NAME,
        "eventSeverity": config.ENFORCE_EVENT_SEVERITY,
        "eventType": config.ENFORCE_EVENT_TYPE,
    }


def block_malicious_domain(domain: str) -> bool:
    """Block a malicious domain using Cisco Umbrella Enforcement API.

    Args:
        domain: Malicious domain name to add to the Umbrella block list.

    Returns:
        True if the block request succeeded (or simulated in demo mode), False otherwise.
    """
    clean_domain = domain.strip()
    if not clean_domain:
        config.LOGGER.error("Empty domain provided to block_malicious_domain.")
        print("❌ Invalid input: Domain name cannot be empty.")
        return False

    # డెమో మోడ్ లో ఉన్నప్పుడు నిజమైన API కాల్ చేయకుండా సిమ్యులేట్ చేస్తాము
    # Simulate domain block immediately when DEMO_MODE is active
    if config.DEMO_MODE:
        config.LOGGER.info("[DEMO] Simulating Umbrella Enforcement block for %s", clean_domain)
        print(f"🚫 Domain BLOCKED: {clean_domain}")
        return True

    if config.is_missing_secret(config.UMBRELLA_ENFORCE_KEY):
        config.LOGGER.error("UMBRELLA_ENFORCE_KEY is missing or still set to placeholder in .env.")
        print("❌ Cannot block domain: UMBRELLA_ENFORCE_KEY is not configured.")
        return False

    payload = _build_enforcement_payload(clean_domain)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    try:
        config.LOGGER.info("Sending block event to Cisco Umbrella Enforcement for %s", clean_domain)
        response = requests.post(
            config.UMBRELLA_ENFORCE_URL,
            params={"customerKey": config.UMBRELLA_ENFORCE_KEY},
            json=payload,
            headers=headers,
            timeout=config.REQUEST_TIMEOUT,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        config.LOGGER.error("Umbrella Enforcement API timed out after %ss.", config.REQUEST_TIMEOUT)
        print(f"⏱️ Domain block timed out for '{clean_domain}'.")
        return False
    except requests.exceptions.RequestException as exc:
        config.LOGGER.error(
            "Umbrella Enforcement API request failed: %s",
            config.sanitize_error_text(str(exc)),
        )
        print(f"❌ Failed to block domain '{clean_domain}' via Cisco Umbrella Enforcement.")
        return False

    print(f"🚫 Domain BLOCKED: {clean_domain} (HTTP {response.status_code})")
    return True
