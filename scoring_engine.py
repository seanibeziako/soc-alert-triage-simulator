#!/usr/bin/env python3
"""
SOC Alert Triage Simulator - Scoring Engine

Evaluates analyst triage decisions against correct answers and provides
detailed scoring with feedback. Tracks accuracy across classification,
severity assessment, and response action selection.
"""

import time


# Points awarded for each correct decision component
SCORING_WEIGHTS = {
    "classification": 40,   # Correct TP / FP / needs_escalation
    "severity": 30,         # Correct severity rating
    "actions": 30,          # Correct response actions selected
}

# Severity levels ranked for partial credit calculation
SEVERITY_RANKS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class TriageResult:
    """Stores the result of a single alert triage evaluation."""

    def __init__(self, alert_id, alert_title):
        self.alert_id = alert_id
        self.alert_title = alert_title
        self.classification_score = 0
        self.severity_score = 0
        self.actions_score = 0
        self.total_score = 0
        self.max_score = 100
        self.time_taken = 0.0
        self.feedback = []

    @property
    def percentage(self):
        """Calculate the percentage score."""
        if self.max_score == 0:
            return 0.0
        return (self.total_score / self.max_score) * 100

    def add_feedback(self, message):
        """Add a feedback message to the result."""
        self.feedback.append(message)


class ScoringEngine:
    """
    Evaluates triage decisions and maintains session statistics.

    The scoring engine compares analyst responses to the correct answers
    stored in each alert scenario. It awards points for classification
    accuracy, severity assessment, and response action selection.
    """

    def __init__(self):
        self.results = []
        self.session_start = time.time()

    def evaluate_triage(self, alert, analyst_classification, analyst_severity,
                        analyst_actions, time_taken=0.0):
        """
        Evaluate an analyst's triage decisions for a single alert.

        Args:
            alert: The alert scenario dictionary.
            analyst_classification: 'true_positive', 'false_positive', or 'needs_escalation'.
            analyst_severity: 'low', 'medium', 'high', or 'critical'.
            analyst_actions: List of response action strings selected.
            time_taken: Time in seconds the analyst spent on this alert.

        Returns:
            TriageResult: Detailed scoring result with feedback.
        """
        result = TriageResult(alert.get("id", "N/A"), alert.get("title", "Unknown"))
        result.time_taken = time_taken

        # --- Score classification ---
        correct_class = alert.get("correct_classification", "")
        if analyst_classification == correct_class:
            result.classification_score = SCORING_WEIGHTS["classification"]
            result.add_feedback(
                f"[CORRECT] Classification: {analyst_classification}"
            )
        else:
            result.classification_score = 0
            result.add_feedback(
                f"[INCORRECT] Classification: You chose '{analyst_classification}', "
                f"correct answer was '{correct_class}'"
            )

        # --- Score severity ---
        correct_sev = alert.get("correct_severity", "")
        if analyst_severity == correct_sev:
            result.severity_score = SCORING_WEIGHTS["severity"]
            result.add_feedback(f"[CORRECT] Severity: {analyst_severity}")
        else:
            analyst_rank = SEVERITY_RANKS.get(analyst_severity, 0)
            correct_rank = SEVERITY_RANKS.get(correct_sev, 0)
            distance = abs(analyst_rank - correct_rank)
            if distance == 1:
                result.severity_score = SCORING_WEIGHTS["severity"] // 2
                result.add_feedback(
                    f"[PARTIAL] Severity: You chose '{analyst_severity}', "
                    f"correct was '{correct_sev}' (partial credit - off by one level)"
                )
            else:
                result.severity_score = 0
                result.add_feedback(
                    f"[INCORRECT] Severity: You chose '{analyst_severity}', "
                    f"correct was '{correct_sev}'"
                )

        # --- Score response actions ---
        correct_actions = set(alert.get("correct_actions", []))
        selected_actions = set(analyst_actions)

        if correct_actions:
            correct_selected = selected_actions & correct_actions
            missed = correct_actions - selected_actions
            unnecessary = selected_actions - correct_actions

            action_accuracy = len(correct_selected) / len(correct_actions)

            # Penalty for unnecessary actions (over-response wastes resources)
            if unnecessary:
                penalty = len(unnecessary) * 0.1
                action_accuracy = max(0, action_accuracy - penalty)

            result.actions_score = int(SCORING_WEIGHTS["actions"] * action_accuracy)

            if correct_selected == correct_actions and not unnecessary:
                result.add_feedback("[CORRECT] Response actions: All correct actions selected")
            else:
                if correct_selected:
                    result.add_feedback(
                        f"[PARTIAL] Correct actions: {', '.join(sorted(correct_selected))}"
                    )
                if missed:
                    result.add_feedback(
                        f"[MISSED] Should have selected: {', '.join(sorted(missed))}"
                    )
                if unnecessary:
                    result.add_feedback(
                        f"[UNNECESSARY] Not needed: {', '.join(sorted(unnecessary))}"
                    )
        else:
            result.actions_score = SCORING_WEIGHTS["actions"]

        # --- Calculate total ---
        result.total_score = (
            result.classification_score
            + result.severity_score
            + result.actions_score
        )

        self.results.append(result)
        return result

    def get_session_stats(self):
        """
        Calculate aggregate statistics for the current triage session.

        Returns:
            dict: Session statistics including score, accuracy, time, and grade.
        """
        if not self.results:
            return {
                "total_alerts": 0,
                "total_score": 0,
                "max_possible": 0,
                "percentage": 0.0,
                "grade": "N/A",
                "avg_response_time": 0.0,
                "classification_accuracy": 0.0,
                "severity_accuracy": 0.0,
                "actions_accuracy": 0.0,
            }

        total_score = sum(r.total_score for r in self.results)
        max_possible = sum(r.max_score for r in self.results)
        percentage = (total_score / max_possible * 100) if max_possible else 0

        class_total = sum(r.classification_score for r in self.results)
        class_max = SCORING_WEIGHTS["classification"] * len(self.results)
        sev_total = sum(r.severity_score for r in self.results)
        sev_max = SCORING_WEIGHTS["severity"] * len(self.results)
        act_total = sum(r.actions_score for r in self.results)
        act_max = SCORING_WEIGHTS["actions"] * len(self.results)

        avg_time = sum(r.time_taken for r in self.results) / len(self.results)

        return {
            "total_alerts": len(self.results),
            "total_score": total_score,
            "max_possible": max_possible,
            "percentage": round(percentage, 1),
            "grade": self._calculate_grade(percentage),
            "avg_response_time": round(avg_time, 1),
            "classification_accuracy": round(
                class_total / class_max * 100, 1
            ) if class_max else 0,
            "severity_accuracy": round(
                sev_total / sev_max * 100, 1
            ) if sev_max else 0,
            "actions_accuracy": round(
                act_total / act_max * 100, 1
            ) if act_max else 0,
        }

    @staticmethod
    def _calculate_grade(percentage):
        """Convert a percentage score to a letter grade."""
        if percentage >= 95:
            return "A+"
        elif percentage >= 90:
            return "A"
        elif percentage >= 85:
            return "B+"
        elif percentage >= 80:
            return "B"
        elif percentage >= 75:
            return "C+"
        elif percentage >= 70:
            return "C"
        elif percentage >= 65:
            return "D+"
        elif percentage >= 60:
            return "D"
        else:
            return "F"

    def reset(self):
        """Reset all session data for a new training session."""
        self.results = []
        self.session_start = time.time()
