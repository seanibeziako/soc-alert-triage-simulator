#!/usr/bin/env python3
"""
SOC Alert Triage Simulator

An interactive training tool that generates realistic SOC alerts and
walks security analysts through the triage process with scoring and
detailed feedback. Designed for cybersecurity students and junior SOC
analysts to practice alert classification, severity assessment, and
incident response action selection.

Usage:
    python triage_simulator.py              # Standard triage mode
    python triage_simulator.py --training   # Training mode with explanations
    python triage_simulator.py --count 10   # Triage 10 alerts
    python triage_simulator.py --category "Malware Detection"
"""

import argparse
import sys
import time

from alert_generator import (
    generate_alert_batch,
    get_available_categories,
    get_scenario_count,
)
from scoring_engine import ScoringEngine
from display import (
    print_banner,
    print_separator,
    print_alert,
    print_classification_menu,
    print_severity_menu,
    print_actions_menu,
    print_triage_result,
    print_session_summary,
    white_bright,
    cyan,
    yellow,
)


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

CLASSIFICATION_MAP = {
    "1": "true_positive",
    "2": "false_positive",
    "3": "needs_escalation",
}

SEVERITY_MAP = {
    "1": "low",
    "2": "medium",
    "3": "high",
    "4": "critical",
}


def get_user_choice(prompt, valid_choices, allow_quit=True):
    """
    Prompt the user for input and validate against allowed choices.

    Args:
        prompt: The input prompt string.
        valid_choices: Set or list of valid input strings.
        allow_quit: If True, 'q' is accepted to quit.

    Returns:
        str: The validated user input, or 'q' if quitting.
    """
    while True:
        try:
            choice = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return "q"

        if allow_quit and choice == "q":
            return "q"

        if choice in valid_choices:
            return choice

        print(f"    Invalid input. Please enter one of: {', '.join(sorted(valid_choices))}")
        if allow_quit:
            print("    Enter 'q' to quit.")


def get_action_selections(action_map):
    """
    Prompt the user to select multiple response actions.

    Args:
        action_map: Dictionary mapping number strings to action ID strings.

    Returns:
        list: Selected action ID strings, or None if user quits.
    """
    while True:
        try:
            raw = input("  Your selections (comma-separated numbers): ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None

        if raw.lower() == "q":
            return None

        # Parse comma-separated numbers
        selections = [s.strip() for s in raw.split(",") if s.strip()]

        if not selections:
            print("    Please select at least one action.")
            continue

        # Validate all selections
        invalid = [s for s in selections if s not in action_map]
        if invalid:
            print(f"    Invalid selection(s): {', '.join(invalid)}")
            print(f"    Valid options are 1-{len(action_map)}.")
            continue

        # Convert numbers to action IDs
        actions = [action_map[s] for s in selections]

        # Remove duplicates while preserving order
        seen = set()
        unique_actions = []
        for a in actions:
            if a not in seen:
                seen.add(a)
                unique_actions.append(a)

        return unique_actions


# ---------------------------------------------------------------------------
# Main triage loop
# ---------------------------------------------------------------------------

def run_triage_session(alerts, training_mode=False):
    """
    Run an interactive triage session on a list of alerts.

    Args:
        alerts: List of alert dictionaries to triage.
        training_mode: If True, show correct answers and explanations
                       after each alert.

    Returns:
        ScoringEngine: The scoring engine with all results.
    """
    engine = ScoringEngine()
    total = len(alerts)

    print()
    mode_label = "TRAINING MODE" if training_mode else "TRIAGE MODE"
    print(white_bright(f"  Starting {mode_label} - {total} alerts to triage"))
    if training_mode:
        print(yellow("  Explanations will be shown after each alert."))
    print(f"  Enter 'q' at any prompt to end the session early.")
    print()

    for i, alert in enumerate(alerts, 1):
        # Display the alert
        print_alert(alert, alert_number=i, total=total)

        # Track response time
        start_time = time.time()

        # --- Classification ---
        print_classification_menu()
        choice = get_user_choice(
            "  Your classification (1-3): ",
            set(CLASSIFICATION_MAP.keys()),
        )
        if choice == "q":
            print("\n  Session ended early by user.\n")
            break
        analyst_classification = CLASSIFICATION_MAP[choice]

        # --- Severity ---
        print_severity_menu()
        choice = get_user_choice(
            "  Your severity (1-4): ",
            set(SEVERITY_MAP.keys()),
        )
        if choice == "q":
            print("\n  Session ended early by user.\n")
            break
        analyst_severity = SEVERITY_MAP[choice]

        # --- Response Actions ---
        action_map = print_actions_menu()
        analyst_actions = get_action_selections(action_map)
        if analyst_actions is None:
            print("\n  Session ended early by user.\n")
            break

        # Calculate response time
        elapsed = time.time() - start_time

        # Evaluate the triage
        result = engine.evaluate_triage(
            alert,
            analyst_classification,
            analyst_severity,
            analyst_actions,
            time_taken=elapsed,
        )

        # Show result
        print_triage_result(result, training_mode=training_mode, alert=alert)

        # Pause between alerts
        if i < total:
            try:
                input("  Press Enter to continue to the next alert...")
            except (EOFError, KeyboardInterrupt):
                print("\n  Session ended early by user.\n")
                break

    return engine


# ---------------------------------------------------------------------------
# Main menu
# ---------------------------------------------------------------------------

def show_main_menu():
    """Display the main menu and return the user's choice."""
    print(white_bright("  MAIN MENU"))
    print_separator("-", 50)
    print()
    print("    1. Start Triage Session (all alert types)")
    print("    2. Start Triage Session (specific category)")
    print("    3. Training Mode (with explanations)")
    print("    4. View Available Categories")
    print("    5. Quit")
    print()
    return get_user_choice("  Select an option (1-5): ", {"1", "2", "3", "4", "5"}, allow_quit=False)


def select_category():
    """Let the user pick a specific alert category."""
    categories = get_available_categories()
    print()
    print(white_bright("  AVAILABLE CATEGORIES:"))
    for i, cat in enumerate(categories, 1):
        print(f"    {i}. {cat}")
    print()

    valid = {str(i) for i in range(1, len(categories) + 1)}
    choice = get_user_choice("  Select category number: ", valid)
    if choice == "q":
        return None
    return categories[int(choice) - 1]


def get_alert_count():
    """Ask the user how many alerts they want in the session."""
    print()
    while True:
        try:
            raw = input("  How many alerts? (1-20, default 5): ").strip()
        except (EOFError, KeyboardInterrupt):
            return None

        if raw.lower() == "q":
            return None

        if not raw:
            return 5

        try:
            count = int(raw)
            if 1 <= count <= 20:
                return count
            print("    Please enter a number between 1 and 20.")
        except ValueError:
            print("    Please enter a valid number.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    """Main entry point for the SOC Alert Triage Simulator."""
    parser = argparse.ArgumentParser(
        description="SOC Alert Triage Simulator - Interactive training tool for SOC analysts"
    )
    parser.add_argument(
        "--training", action="store_true",
        help="Enable training mode with explanations after each alert"
    )
    parser.add_argument(
        "--count", type=int, default=0,
        help="Number of alerts to triage (1-20)"
    )
    parser.add_argument(
        "--category", type=str, default=None,
        help="Filter alerts by category"
    )
    args = parser.parse_args()

    print_banner()

    scenario_count = get_scenario_count()
    print(f"  {scenario_count} alert scenarios loaded across {len(get_available_categories())} categories")
    print()

    # Command-line quick start
    if args.count > 0:
        count = min(args.count, 20)
        alerts = generate_alert_batch(count=count, category=args.category)
        engine = run_triage_session(alerts, training_mode=args.training)
        if engine.results:
            print_session_summary(engine.get_session_stats())
        return

    # Interactive menu loop
    while True:
        choice = show_main_menu()

        if choice == "5" or choice == "q":
            print("\n  Thank you for training. Stay vigilant!\n")
            break

        elif choice == "4":
            categories = get_available_categories()
            print()
            print(white_bright("  AVAILABLE ALERT CATEGORIES:"))
            for cat in categories:
                print(f"    - {cat}")
            print()
            continue

        training_mode = (choice == "3")
        category = None

        if choice == "2":
            category = select_category()
            if category is None:
                continue

        count = get_alert_count()
        if count is None:
            continue

        # Generate and run
        try:
            alerts = generate_alert_batch(count=count, category=category)
        except ValueError as e:
            print(f"\n  Error: {e}\n")
            continue

        engine = run_triage_session(alerts, training_mode=training_mode)

        if engine.results:
            print_session_summary(engine.get_session_stats())


if __name__ == "__main__":
    main()
