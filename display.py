#!/usr/bin/env python3
"""
SOC Alert Triage Simulator - Display Module

Handles all terminal output formatting for the simulator, including
alert presentation, menus, scoring displays, and color coding.
Uses colorama for cross-platform terminal colors when available.
"""

import sys

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


# ---------------------------------------------------------------------------
# Color helpers - gracefully degrade if colorama is not installed
# ---------------------------------------------------------------------------

def _color(text, color_code):
    """Apply color if colorama is available."""
    if HAS_COLOR:
        return f"{color_code}{text}{Style.RESET_ALL}"
    return text


def red(text):
    return _color(text, Fore.RED)


def green(text):
    return _color(text, Fore.GREEN)


def yellow(text):
    return _color(text, Fore.YELLOW)


def cyan(text):
    return _color(text, Fore.CYAN)


def magenta(text):
    return _color(text, Fore.MAGENTA)


def white_bright(text):
    if HAS_COLOR:
        return f"{Style.BRIGHT}{text}{Style.RESET_ALL}"
    return text


# ---------------------------------------------------------------------------
# Severity color mapping
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    "low": green,
    "medium": yellow,
    "high": red,
    "critical": lambda t: _color(t, Fore.RED + (Style.BRIGHT if HAS_COLOR else "")),
}


def severity_colored(severity_text):
    """Return the severity string with appropriate color coding."""
    color_fn = SEVERITY_COLORS.get(severity_text.lower(), lambda t: t)
    return color_fn(severity_text.upper())


# ---------------------------------------------------------------------------
# Display functions
# ---------------------------------------------------------------------------

def print_banner():
    """Print the application banner."""
    banner = """
===========================================================================
     SOC ALERT TRIAGE SIMULATOR
     Interactive Security Operations Center Training Tool
===========================================================================
"""
    print(cyan(banner))


def print_separator(char="-", width=75):
    """Print a horizontal separator line."""
    print(char * width)


def print_alert(alert, alert_number=None, total=None):
    """
    Display a formatted SOC alert for analyst triage.

    Args:
        alert: Alert dictionary containing all scenario data.
        alert_number: Current alert number in the session (optional).
        total: Total number of alerts in the session (optional).
    """
    print()
    print_separator("=")

    header = f"  ALERT: {alert['title']}"
    if alert_number and total:
        header = f"  [{alert_number}/{total}] {header}"
    print(white_bright(header))

    print_separator("=")
    print()

    # Alert metadata
    print(f"  Alert ID:     {alert.get('id', 'N/A')}")
    print(f"  Timestamp:    {alert.get('timestamp', 'N/A')}")
    print(f"  Alert Type:   {alert.get('alert_type', 'N/A')}")
    print(f"  Severity:     {severity_colored(alert.get('severity', 'unknown'))}")
    print(f"  Protocol:     {alert.get('protocol', 'N/A')}")
    print()

    # Network information
    print(white_bright("  NETWORK DETAILS:"))
    print(f"  Source IP:    {alert.get('source_ip', 'N/A')}")
    print(f"  Dest IP:      {alert.get('dest_ip', 'N/A')}")
    print(f"  Dest Host:    {alert.get('dest_hostname', 'N/A')}")
    print(f"  Dest Port:    {alert.get('dest_port', 'N/A')}")
    print()

    # Raw log snippet
    print(white_bright("  RAW LOG:"))
    print_separator("-", 60)
    for line in alert.get("raw_log", "No log data available").split("\n"):
        print(f"  {line}")
    print_separator("-", 60)
    print()

    # Context clues
    print(white_bright("  CONTEXT / INTELLIGENCE:"))
    for i, clue in enumerate(alert.get("context_clues", []), 1):
        print(f"    {i}. {clue}")
    print()


def print_classification_menu():
    """Display the classification options menu."""
    print(white_bright("  CLASSIFICATION - How do you classify this alert?"))
    print()
    print("    1. True Positive  - Confirmed malicious activity")
    print("    2. False Positive - Benign activity, not a real threat")
    print("    3. Needs Escalation - Requires further investigation by senior analyst")
    print()


def print_severity_menu():
    """Display the severity selection menu."""
    print(white_bright("  SEVERITY - What severity level do you assign?"))
    print()
    print(f"    1. {severity_colored('low')}      - Minimal impact, routine handling")
    print(f"    2. {severity_colored('medium')}   - Moderate impact, timely response needed")
    print(f"    3. {severity_colored('high')}     - Significant impact, urgent response needed")
    print(f"    4. {severity_colored('critical')} - Severe impact, immediate response required")
    print()


def print_actions_menu():
    """Display the available response actions menu."""
    actions = [
        ("1", "block_source_ip", "Block the source IP address at the firewall"),
        ("2", "block_destination_domain", "Block the destination domain/IP"),
        ("3", "isolate_endpoint", "Isolate the affected endpoint from the network"),
        ("4", "disable_account_immediately", "Disable the affected user account"),
        ("5", "force_password_reset", "Force a password reset for affected accounts"),
        ("6", "revoke_active_sessions", "Revoke all active sessions for the user"),
        ("7", "scan_full_system", "Run a full antivirus/EDR scan on the endpoint"),
        ("8", "check_for_successful_logins", "Check logs for any successful logins"),
        ("9", "check_email_gateway", "Review email gateway logs for similar messages"),
        ("10", "escalate_to_incident_response", "Escalate to the incident response team"),
        ("11", "notify_sysadmin", "Notify the system administrator"),
        ("12", "notify_user", "Contact the affected user"),
        ("13", "notify_management", "Notify management/leadership"),
        ("14", "preserve_evidence", "Preserve forensic evidence"),
        ("15", "forensic_analysis", "Perform detailed forensic analysis"),
        ("16", "review_ssh_configuration", "Review SSH/remote access configuration"),
        ("17", "check_lateral_movement", "Check for signs of lateral movement"),
        ("18", "review_dns_logs", "Review DNS query logs"),
        ("19", "check_for_malware", "Check for malware indicators"),
        ("20", "rotate_credentials", "Rotate affected credentials/keys"),
        ("21", "close_alert", "Close the alert (no action needed)"),
        ("22", "verify_with_user", "Verify activity with the reported user"),
        ("23", "tune_dlp_rule", "Tune DLP/detection rule to reduce false positives"),
        ("24", "tune_email_filter", "Tune email filter rules"),
        ("25", "add_av_exclusion", "Add AV exclusion for approved software"),
        ("26", "verify_backup_schedule", "Verify the backup schedule and configuration"),
        ("27", "verify_dns_configuration", "Verify DNS server configuration"),
        ("28", "enable_mfa", "Enable or enforce multi-factor authentication"),
        ("29", "enable_geo_blocking", "Enable geographic IP blocking"),
        ("30", "check_compromised_accounts", "Check for other compromised accounts"),
        ("31", "check_for_unauthorized_access", "Check for unauthorized access attempts"),
        ("32", "audit_account_activity", "Audit all recent account activity"),
        ("33", "review_offboarding_process", "Review employee offboarding process"),
        ("34", "involve_legal_team", "Involve the legal team"),
        ("35", "disable_network_shares", "Disable affected network shares"),
        ("36", "check_backup_integrity", "Verify backup integrity"),
        ("37", "activate_incident_response_plan", "Activate the full IR plan"),
        ("38", "check_data_accessed", "Audit what data was accessed"),
        ("39", "scan_network_for_similar_activity", "Scan network for similar activity"),
        ("40", "update_threat_intelligence", "Update threat intelligence feeds"),
        ("41", "review_usb_activity", "Review USB device activity logs"),
    ]

    print(white_bright("  RESPONSE ACTIONS - Select all appropriate actions"))
    print("  (Enter numbers separated by commas, e.g., 1,3,10)")
    print()
    for num, action_id, description in actions:
        print(f"    {num:>2}. [{action_id}] {description}")
    print()

    return {num: action_id for num, action_id, _ in actions}


def print_triage_result(result, training_mode=False, alert=None):
    """
    Display the scoring result for a single alert triage.

    Args:
        result: TriageResult object with scores and feedback.
        training_mode: If True, show the full explanation.
        alert: Original alert dict (needed for explanation in training mode).
    """
    print()
    print_separator("=")
    print(white_bright(f"  TRIAGE RESULT - {result.alert_title}"))
    print_separator("=")
    print()

    # Score breakdown
    print(f"  Classification:  {result.classification_score}/40")
    print(f"  Severity:        {result.severity_score}/30")
    print(f"  Response Actions: {result.actions_score}/30")
    print_separator("-", 40)

    score_text = f"  TOTAL SCORE: {result.total_score}/100 ({result.percentage:.0f}%)"
    if result.percentage >= 80:
        print(green(score_text))
    elif result.percentage >= 60:
        print(yellow(score_text))
    else:
        print(red(score_text))

    print(f"  Response Time: {result.time_taken:.1f} seconds")
    print()

    # Feedback
    print(white_bright("  FEEDBACK:"))
    for fb in result.feedback:
        if "[CORRECT]" in fb:
            print(f"    {green(fb)}")
        elif "[PARTIAL]" in fb:
            print(f"    {yellow(fb)}")
        elif "[INCORRECT]" in fb or "[MISSED]" in fb:
            print(f"    {red(fb)}")
        else:
            print(f"    {yellow(fb)}")
    print()

    # Training mode explanation
    if training_mode and alert:
        explanation = alert.get("explanation", "No explanation available.")
        print(white_bright("  EXPLANATION:"))
        print_separator("-", 60)
        # Word-wrap the explanation
        words = explanation.split()
        line = "    "
        for word in words:
            if len(line) + len(word) + 1 > 72:
                print(line)
                line = "    " + word
            else:
                line += " " + word if line.strip() else "    " + word
        if line.strip():
            print(line)
        print_separator("-", 60)
        print()


def print_session_summary(stats):
    """
    Display the final session summary with aggregate statistics.

    Args:
        stats: Dictionary of session statistics from ScoringEngine.
    """
    print()
    print_separator("=")
    print(white_bright("  SESSION SUMMARY"))
    print_separator("=")
    print()

    print(f"  Alerts Triaged:          {stats['total_alerts']}")
    print(f"  Total Score:             {stats['total_score']}/{stats['max_possible']}")

    pct = stats["percentage"]
    grade = stats["grade"]
    if pct >= 80:
        print(f"  Overall Percentage:      {green(f'{pct}%')}")
        print(f"  Grade:                   {green(grade)}")
    elif pct >= 60:
        print(f"  Overall Percentage:      {yellow(f'{pct}%')}")
        print(f"  Grade:                   {yellow(grade)}")
    else:
        print(f"  Overall Percentage:      {red(f'{pct}%')}")
        print(f"  Grade:                   {red(grade)}")

    print()
    print(white_bright("  ACCURACY BREAKDOWN:"))
    print(f"    Classification:  {stats['classification_accuracy']}%")
    print(f"    Severity:        {stats['severity_accuracy']}%")
    print(f"    Actions:         {stats['actions_accuracy']}%")
    print()
    print(f"  Avg Response Time:       {stats['avg_response_time']}s per alert")
    print()

    # Performance commentary
    if pct >= 90:
        print(green("  Excellent work! You demonstrate strong SOC analyst skills."))
    elif pct >= 75:
        print(yellow("  Good performance. Review missed items to sharpen your skills."))
    elif pct >= 60:
        print(yellow("  Adequate, but there is room for improvement. Study the explanations."))
    else:
        print(red("  Needs improvement. Review training materials and try again."))

    print()
    print_separator("=")
    print()
