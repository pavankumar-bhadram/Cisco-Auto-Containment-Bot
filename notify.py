"""
notify.py - SOC Team Alerting via Slack Incoming Webhook.
SOC టీమ్ కి Slack ద్వారా తక్షణ అలర్ట్ పంపే మాడ్యూల్.
"""

from __future__ import annotations

from datetime import datetime, timezone

import requests

import config


def _format_alert_message(domain: str, device_guid: str, action: str) -> str:
    """Build a readable SOC notification string."""
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return (
        "🚨 *CISCO AUTO-CONTAINMENT SOC ALERT* 🚨\n"
        f"• *Malicious Domain:* `{domain}`\n"
        f"• *Device Connector GUID:* `{device_guid}`\n"
        f"• *Action Taken:* {action}\n"
        f"• *Timestamp:* {timestamp_utc}\n"
        "• *Status:* Automated response executed under 60s SLA"
    )


def send_slack_alert(domain: str, device_guid: str, action: str) -> bool:
    """Send an automated containment alert to the SOC Slack channel.

    Args:
        domain: Detected malicious domain.
        device_guid: Infected endpoint Connector GUID.
        action: Summary of containment actions taken.

    Returns:
        True if the Slack alert succeeded (or printed in demo/fallback mode), False on HTTP error.
    """
    message_text = _format_alert_message(domain.strip(), device_guid.strip(), action.strip())

    # DEMO_MODE లో ఉన్నా లేదా Slack Webhook URL లేకపోయినా కన్సోల్ లో చూపిస్తాము
    # Print alert to console if DEMO_MODE is active or Slack webhook is not configured
    if config.DEMO_MODE or config.is_missing_secret(config.SLACK_WEBHOOK_URL):
        mode_tag = "DEMO" if config.DEMO_MODE else "CONSOLE FALLBACK - No Webhook"
        config.LOGGER.info("Printing Slack alert to console (%s).", mode_tag)
        print(f"\n💬 [{mode_tag}] Slack Alert Preview:")
        print("-" * 55)
        print(message_text.replace("*", "").replace("`", ""))
        print("-" * 55)
        return True

    payload = {
        "text": message_text,
        "username": "Cisco SOC Auto-Containment Bot",
        "icon_emoji": ":shield:",
    }

    try:
        config.LOGGER.info("Sending Slack notification to SOC webhook...")
        response = requests.post(
            config.SLACK_WEBHOOK_URL,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=config.REQUEST_TIMEOUT,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        config.LOGGER.error("Slack webhook request timed out after %ss.", config.REQUEST_TIMEOUT)
        print("⏱️ Slack notification timed out.")
        return False
    except requests.exceptions.RequestException as exc:
        config.LOGGER.error(
            "Slack webhook request failed: %s",
            config.sanitize_error_text(str(exc)),
        )
        print("❌ Failed to send Slack alert. Check SLACK_WEBHOOK_URL in .env.")
        return False

    print("📢 Slack alert sent to SOC team!")
    return True
