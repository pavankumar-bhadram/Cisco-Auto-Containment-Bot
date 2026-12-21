"""
isolate_device.py - Endpoint Isolation via Cisco Secure Endpoint (AMP) API.
సిస్కో సెక్యూర్ ఎండ్ పాయింట్ (AMP) API ద్వారా సోకిన కంప్యూటర్ ని ఐసోలేట్ చేసే మాడ్యూల్.
"""

from __future__ import annotations

from urllib.parse import quote

import requests

import config


def isolate_infected_device(connector_guid: str) -> bool:
    """Isolate an infected endpoint using Cisco Secure Endpoint (AMP) API.

    Args:
        connector_guid: Unique Cisco Secure Endpoint Connector GUID of the device.

    Returns:
        True if isolation succeeded (or simulated in demo mode), False otherwise.
    """
    clean_guid = connector_guid.strip()
    if not clean_guid:
        config.LOGGER.error("Empty connector_guid provided to isolate_infected_device.")
        print("❌ Invalid input: Device Connector GUID cannot be empty.")
        return False

    # డెమో మోడ్ లో ఉన్నప్పుడు పరికరం ఐసోలేషన్ ని సిమ్యులేట్ చేస్తాము
    # Simulate device isolation in Demo Mode so presentation works offline/without keys
    if config.DEMO_MODE:
        config.LOGGER.info("[DEMO] Simulating AMP host isolation for GUID %s", clean_guid)
        print(f"🔒 Device ISOLATED: {clean_guid} (Unlock Code: {config.AMP_UNLOCK_CODE})")
        return True

    if config.is_missing_secret(config.AMP_CLIENT_ID) or config.is_missing_secret(config.AMP_API_KEY):
        config.LOGGER.error("AMP_CLIENT_ID or AMP_API_KEY is missing or placeholder in .env.")
        print("❌ Cannot isolate device: AMP API credentials are not configured.")
        return False

    url = config.AMP_ISOLATION_URL.format(connector_guid=quote(clean_guid, safe=""))
    payload = {
        "comment": config.AMP_ISOLATION_COMMENT,
        "unlock_code": config.AMP_UNLOCK_CODE,
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    try:
        config.LOGGER.info("Requesting Cisco Secure Endpoint isolation for GUID: %s", clean_guid)
        response = requests.put(
            url,
            auth=(config.AMP_CLIENT_ID, config.AMP_API_KEY),
            json=payload,
            headers=headers,
            timeout=config.REQUEST_TIMEOUT,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        config.LOGGER.error("Cisco AMP Isolation API timed out after %ss.", config.REQUEST_TIMEOUT)
        print(f"⏱️ Device isolation timed out for GUID '{clean_guid}'.")
        return False
    except requests.exceptions.RequestException as exc:
        config.LOGGER.error(
            "Cisco AMP Isolation API request failed: %s",
            config.sanitize_error_text(str(exc)),
        )
        print(f"❌ Failed to isolate device '{clean_guid}' via Cisco Secure Endpoint.")
        return False

    isolation_status = "isolated"
    try:
        body = response.json()
        if isinstance(body, dict):
            isolation_status = (
                body.get("data", {}).get("isolation", {}).get("status", "isolated")
            )
    except ValueError:
        pass

    print(
        f"🔒 Device ISOLATED: {clean_guid} "
        f"(Status: {isolation_status}, Unlock Code: {config.AMP_UNLOCK_CODE})"
    )
    return True
