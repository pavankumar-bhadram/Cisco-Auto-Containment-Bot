"""
auto_contain.py - Main Threat Containment Orchestrator (< 60s Automated SOC Response).
ప్రధాన ఆటో-కంటైన్మెంట్ స్క్రిప్ట్ - 60 సెకన్లలోపు ముప్పును అరికట్టే ఆటోమేషన్ ఇంజిన్.
"""

from __future__ import annotations

import argparse
import sys
import time

from block_domain import block_malicious_domain
import config
from investigate import check_domain_threat
from isolate_device import isolate_infected_device
from notify import send_slack_alert


def print_banner(threat_domain: str, device_guid: str) -> None:
    """Display a clean SOC automation banner in the terminal.
    టర్మినల్ లో ఆకర్షణీయమైన SOC ఆటోమేషన్ బ్యానర్ ని ప్రింట్ చేస్తుంది.
    """
    mode_label = "DEMO MODE (Simulated APIs)" if config.DEMO_MODE else "LIVE MODE (Cisco Production/Sandbox APIs)"
    banner = (
        "\n"
        "======================================================================\n"
        "   🛡️  CISCO AUTO-CONTAINMENT SOC ENGINE  |  UNDER 60s RESPONSE  🛡️\n"
        "======================================================================\n"
        f"   🌐 Target Domain : {threat_domain}\n"
        f"   💻 Device GUID   : {device_guid}\n"
        f"   ⚙️  Execution Mode: {mode_label}\n"
        "======================================================================"
    )
    print(banner)


def _build_action_summary(domain_blocked: bool, device_isolated: bool) -> str:
    """Create a human-readable summary of containment actions executed."""
    actions: list[str] = []
    actions.append("Domain Blocked" if domain_blocked else "Domain Block FAILED")
    actions.append("Device Isolated" if device_isolated else "Device Isolation FAILED")
    return " & ".join(actions)


def auto_contain(threat_domain: str, device_guid: str) -> bool:
    """Execute the 4-step Cisco automated threat containment workflow.

    Steps:
        1. Check domain reputation via Cisco Umbrella Investigate API. Exit if safe.
        2. Block malicious domain via Cisco Umbrella Enforcement API.
        3. Isolate infected endpoint via Cisco Secure Endpoint (AMP) API.
        4. Notify the SOC team via Slack webhook.

    Args:
        threat_domain: Suspicious domain name from alert.
        device_guid: Endpoint Connector GUID from Cisco Secure Endpoint.

    Returns:
        True if a threat was found and fully contained (or domain was safely cleared),
        False if an active containment step failed.
    """
    print_banner(threat_domain, device_guid)
    start_time = time.time()

    # దశ 1: డొమైన్ ప్రమాదకరమా కాదా అని తనిఖీ చేయడం (Step 1: Investigate domain reputation)
    print("\n[Step 1/4] 🔍 Investigating domain reputation via Cisco Umbrella...")
    is_malicious = check_domain_threat(threat_domain)

    if not is_malicious:
        elapsed = time.time() - start_time
        print(
            f"\n🟢 SAFE DOMAIN: '{threat_domain}' is not flagged as malicious. "
            f"Exiting without containment ({elapsed:.2f}s)."
        )
        return True

    # దశ 2: హానికరమైన డొమైన్ ని బ్లాక్ చేయడం (Step 2: Block malicious domain)
    print("\n[Step 2/4] 🛡️ Blocking malicious domain via Cisco Umbrella Enforcement...")
    domain_blocked = block_malicious_domain(threat_domain)

    # దశ 3: సోకిన డివైస్ ని నెట్ వర్క్ నుండి ఐసోలేట్ చేయడం (Step 3: Isolate infected device)
    print("\n[Step 3/4] 💻 Isolating infected endpoint via Cisco Secure Endpoint (AMP)...")
    device_isolated = isolate_infected_device(device_guid)

    # దశ 4: SOC టీమ్ కి Slack ద్వారా అలర్ట్ పంపడం (Step 4: Notify SOC team on Slack)
    print("\n[Step 4/4] 📢 Sending containment report to SOC team...")
    action_summary = _build_action_summary(domain_blocked, device_isolated)
    alert_sent = send_slack_alert(threat_domain, device_guid, action_summary)

    total_seconds = time.time() - start_time
    if domain_blocked and device_isolated:
        print(f"\n✅ THREAT CONTAINED IN {total_seconds:.2f} SECONDS")
        if not alert_sent:
            print("⚠️ Note: Containment succeeded, but Slack notification failed.")
        return True

    print(
        f"\n⚠️ CONTAINMENT INCOMPLETE IN {total_seconds:.2f} SECONDS "
        f"(Blocked={domain_blocked}, Isolated={device_isolated}, Notified={alert_sent})"
    )
    return False


def parse_arguments() -> argparse.Namespace:
    """Parse command-line options for domain, device GUID, and demo mode."""
    parser = argparse.ArgumentParser(
        description="Automate threat containment under 60 seconds using Cisco Security APIs.",
        epilog="Example: py auto_contain.py --domain internetbadguys.com --guid abc-123 --demo",
    )
    parser.add_argument(
        "--domain",
        default=config.DEFAULT_DOMAIN,
        help=f"Suspicious domain to investigate and contain (default: {config.DEFAULT_DOMAIN})",
    )
    parser.add_argument(
        "--guid",
        default=config.DEFAULT_GUID,
        help=f"Cisco Secure Endpoint Connector GUID to isolate (default: {config.DEFAULT_GUID})",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in Demo Mode (simulates Cisco & Slack APIs without real keys)",
    )
    return parser.parse_args()


def main() -> int:
    """CLI entry point for Cisco Auto-Containment."""
    args = parse_arguments()

    # కమాండ్ లైన్ లో --demo ఇస్తే డెమో మోడ్ ని బలవంతంగా ఆన్ చేస్తాము
    # Force DEMO_MODE on if --demo flag is passed via CLI
    if args.demo:
        config.DEMO_MODE = True

    try:
        success = auto_contain(args.domain, args.guid)
        return 0 if success else 1
    except KeyboardInterrupt:
        print("\n⛔ Containment workflow interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
