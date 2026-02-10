#!/usr/bin/env python3
"""
SOC Alert Triage Simulator - Alert Generator Module

Loads alert scenarios from JSON files and generates realistic SOC alerts
with timestamps, network details, raw log snippets, and contextual clues
for analyst triage training.
"""

import json
import os
import random
from datetime import datetime, timedelta


# Path to the scenarios directory relative to this module
SCENARIOS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")

# Mapping of scenario filenames to their alert category
SCENARIO_FILES = {
    "brute_force.json": "Failed Login Brute Force",
    "malware_detection.json": "Malware Detection",
    "data_exfiltration.json": "Data Exfiltration",
    "phishing.json": "Phishing Click",
    "unauthorized_access.json": "Unauthorized Access",
    "suspicious_dns.json": "Suspicious DNS Query",
}


def load_all_scenarios():
    """
    Load all alert scenarios from JSON files in the scenarios directory.

    Returns:
        list: A list of all alert scenario dictionaries from every category.
    """
    if not os.path.isdir(SCENARIOS_DIR):
        raise FileNotFoundError(
            f"Scenarios directory not found: {SCENARIOS_DIR}"
        )

    all_scenarios = []
    for filename in SCENARIO_FILES:
        filepath = os.path.join(SCENARIOS_DIR, filename)
        if os.path.exists(filepath):
            with open(filepath, "r", encoding="utf-8") as f:
                scenarios = json.load(f)
                all_scenarios.extend(scenarios)

    if not all_scenarios:
        raise ValueError("No scenarios loaded. Check scenarios/ directory.")

    return all_scenarios


def load_scenarios_by_category(category):
    """
    Load alert scenarios for a specific category.

    Args:
        category: Alert type string (e.g., 'Failed Login Brute Force').

    Returns:
        list: Scenarios matching the requested category.
    """
    all_scenarios = load_all_scenarios()
    return [s for s in all_scenarios if s.get("alert_type") == category]


def generate_timestamp():
    """
    Generate a realistic alert timestamp within the last 24 hours.

    Returns:
        str: Formatted timestamp string.
    """
    now = datetime.now()
    offset = timedelta(
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59),
    )
    alert_time = now - offset
    return alert_time.strftime("%Y-%m-%d %H:%M:%S")


def generate_alert(scenario=None):
    """
    Generate a single alert from a scenario, adding a fresh timestamp.

    If no scenario is provided, one is randomly selected from all available
    scenarios.

    Args:
        scenario: Optional specific scenario dict to use.

    Returns:
        dict: A complete alert dictionary ready for triage.
    """
    if scenario is None:
        scenarios = load_all_scenarios()
        scenario = random.choice(scenarios)

    alert = dict(scenario)
    alert["timestamp"] = generate_timestamp()
    return alert


def generate_alert_batch(count=5, category=None):
    """
    Generate a batch of alerts for a triage session.

    Args:
        count: Number of alerts to generate (default 5).
        category: Optional category filter. If None, alerts are mixed.

    Returns:
        list: A list of alert dictionaries.
    """
    if category:
        pool = load_scenarios_by_category(category)
    else:
        pool = load_all_scenarios()

    if not pool:
        raise ValueError(f"No scenarios available for category: {category}")

    alerts = []
    for _ in range(count):
        scenario = random.choice(pool)
        alerts.append(generate_alert(scenario))

    return alerts


def get_available_categories():
    """
    Return a list of alert categories that have loaded scenarios.

    Returns:
        list: Sorted list of category name strings.
    """
    scenarios = load_all_scenarios()
    categories = set(s.get("alert_type", "Unknown") for s in scenarios)
    return sorted(categories)


def get_scenario_count():
    """
    Return the total number of available scenarios.

    Returns:
        int: Total scenario count across all categories.
    """
    return len(load_all_scenarios())


if __name__ == "__main__":
    scenarios = load_all_scenarios()
    print(f"Loaded {len(scenarios)} total scenarios")
    print(f"Categories: {get_available_categories()}")
    print()
    sample = generate_alert()
    print(f"Sample alert: [{sample['severity'].upper()}] {sample['title']}")
    print(f"  Type: {sample['alert_type']}")
    print(f"  Source: {sample['source_ip']} -> {sample['dest_ip']}")
