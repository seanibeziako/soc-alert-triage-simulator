# SOC Alert Triage Simulator

A Python-based interactive training tool that generates realistic Security Operations Center (SOC) alerts and walks analysts through the triage process with scoring and detailed feedback. Built to help cybersecurity students and junior SOC analysts develop the critical thinking skills needed for effective alert triage.

## What This Project Demonstrates

- Understanding of real-world SOC alert types, log formats, and triage workflows
- Ability to differentiate true positives from false positives using contextual analysis
- Knowledge of incident response procedures and appropriate escalation actions
- Familiarity with SIEM alert patterns, network protocols, and threat indicators
- Python development skills for security tooling

## Features

- **Realistic Alert Scenarios** - 16 hand-crafted scenarios across 6 attack categories with authentic log snippets, network metadata, and contextual intelligence clues
- **Interactive Triage Workflow** - Classify alerts (true positive, false positive, needs escalation), assign severity levels, and select appropriate response actions
- **Scoring Engine** - Evaluates triage decisions against correct answers with partial credit for close calls and detailed per-component feedback
- **Training Mode** - Provides expert explanations after each alert to reinforce learning
- **Performance Statistics** - Tracks classification accuracy, severity accuracy, action accuracy, and average response time across the session
- **Letter Grade System** - Assigns an overall grade (A+ through F) based on triage performance
- **Command-Line Options** - Quick-start sessions with customizable alert count, category filtering, and training mode flags
- **Color-Coded Terminal Output** - Severity levels and feedback are color-coded for quick visual parsing (gracefully degrades without colorama)

## Alert Types Covered

| Category | Description | Example Scenarios |
|----------|-------------|-------------------|
| Failed Login Brute Force | Password spraying, SSH brute force, RDP attacks | SSH enumeration, distributed VPN attack, user lockout |
| Malware Detection | AV/EDR alerts, ransomware, trojans | Emotet trojan, ransomware encryption, PsExec false positive |
| Data Exfiltration | DLP alerts, DNS tunneling, insider threats | Cloud upload by departing employee, DNS data smuggling |
| Phishing Click | Credential harvesting, URL clicks | Typosquatted login page, marketing newsletter false positive |
| Unauthorized Access | Account misuse, privilege escalation | Terminated employee access, service account abuse |
| Suspicious DNS Query | C2 beaconing, DGA detection | 5-minute beacon intervals, domain generation algorithm |

## Installation

1. Clone the repository:

```bash
git clone https://github.com/seanibeziako/soc-alert-triage-simulator.git
cd soc-alert-triage-simulator
```

2. (Optional) Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate      # Linux/macOS
venv\Scripts\activate         # Windows
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

Note: The only dependency is `colorama` for colored terminal output. The simulator works without it - colors are simply disabled.

## Usage

### Interactive Mode (Recommended)

```bash
python triage_simulator.py
```

This launches the main menu where you can choose your session type, alert count, and category.

### Training Mode

```bash
python triage_simulator.py --training
```

Training mode shows the correct answers and detailed expert explanations after each alert - ideal for learning.

### Quick Start with Options

```bash
# Triage 10 random alerts
python triage_simulator.py --count 10

# Practice only malware alerts in training mode
python triage_simulator.py --training --count 5 --category "Malware Detection"

# Focus on phishing scenarios
python triage_simulator.py --count 3 --category "Phishing Click"
```

## Sample Session

```
===========================================================================
     SOC ALERT TRIAGE SIMULATOR
     Interactive Security Operations Center Training Tool
===========================================================================

  16 alert scenarios loaded across 6 categories

  MAIN MENU
--------------------------------------------------

    1. Start Triage Session (all alert types)
    2. Start Triage Session (specific category)
    3. Training Mode (with explanations)
    4. View Available Categories
    5. Quit

  Select an option (1-5): 3

  How many alerts? (1-20, default 5): 2

  Starting TRAINING MODE - 2 alerts to triage

===========================================================================
  [1/2]   ALERT: Multiple Failed SSH Logins from Single Source
===========================================================================

  Alert ID:     BF-001
  Timestamp:    2026-02-09 14:23:01
  Alert Type:   Failed Login Brute Force
  Severity:     HIGH
  Protocol:     SSH

  NETWORK DETAILS:
  Source IP:    203.0.113.45
  Dest IP:      10.0.1.25
  Dest Host:    prod-web-01
  Dest Port:    22

  RAW LOG:
------------------------------------------------------------
  Feb 09 14:23:01 prod-web-01 sshd[4821]: Failed password for root ...
  Feb 09 14:23:03 prod-web-01 sshd[4822]: Failed password for root ...
  [... 247 additional failed attempts over 12 minutes ...]
------------------------------------------------------------

  CONTEXT / INTELLIGENCE:
    1. Source IP geolocated to bulletproof hosting in Eastern Europe
    2. 252 failed login attempts in 12 minutes
    3. Target is an internet-facing production web server
    4. No successful logins from this IP in 90 days
    5. Username enumeration pattern detected

  CLASSIFICATION - How do you classify this alert?

    1. True Positive  - Confirmed malicious activity
    2. False Positive - Benign activity, not a real threat
    3. Needs Escalation - Requires further investigation

  Your classification (1-3): 1

  SEVERITY - What severity level do you assign?

    1. LOW      - Minimal impact, routine handling
    2. MEDIUM   - Moderate impact, timely response needed
    3. HIGH     - Significant impact, urgent response needed
    4. CRITICAL - Severe impact, immediate response required

  Your severity (1-4): 3

  RESPONSE ACTIONS - Select all appropriate actions
  (Enter numbers separated by commas, e.g., 1,3,10)

     1. [block_source_ip] Block the source IP address
     8. [check_for_successful_logins] Check for successful logins
    11. [notify_sysadmin] Notify the system administrator
    16. [review_ssh_configuration] Review SSH configuration

  Your selections (comma-separated numbers): 1,8,11,16

===========================================================================
  TRIAGE RESULT - Multiple Failed SSH Logins from Single Source
===========================================================================

  Classification:   40/40
  Severity:         30/30
  Response Actions:  30/30
  ----------------------------------------
  TOTAL SCORE: 100/100 (100%)
  Response Time: 45.2 seconds

  FEEDBACK:
    [CORRECT] Classification: true_positive
    [CORRECT] Severity: high
    [CORRECT] Response actions: All correct actions selected

  EXPLANATION:
    This is a clear brute force attack. The high volume of failed
    attempts (252 in 12 minutes) from a single external IP targeting
    multiple common usernames on a production server is a textbook
    SSH brute force attack. The source IP belonging to a bulletproof
    hosting provider adds further confidence. Immediate IP blocking
    and review of SSH hardening are appropriate responses.

===========================================================================
  SESSION SUMMARY
===========================================================================

  Alerts Triaged:          2
  Total Score:             185/200
  Overall Percentage:      92.5%
  Grade:                   A

  ACCURACY BREAKDOWN:
    Classification:  100.0%
    Severity:        100.0%
    Actions:         85.0%

  Avg Response Time:       38.5s per alert

  Excellent work! You demonstrate strong SOC analyst skills.
```

## Project Structure

```
soc-alert-triage-simulator/
    triage_simulator.py      # Main entry point and interactive menu
    alert_generator.py       # Loads scenarios and generates alerts
    scoring_engine.py        # Evaluates triage decisions and tracks stats
    display.py               # Terminal output formatting and colors
    requirements.txt         # Python dependencies
    scenarios/               # Alert scenario data files
        brute_force.json
        malware_detection.json
        data_exfiltration.json
        phishing.json
        unauthorized_access.json
        suspicious_dns.json
```

## Technologies Used

- **Python 3** - Core application logic
- **JSON** - Scenario data storage and configuration
- **colorama** - Cross-platform terminal color support
- **argparse** - Command-line argument parsing

## Skills Developed by Using This Tool

- Alert classification (true positive vs. false positive identification)
- Severity assessment based on threat context and business impact
- Incident response action selection and prioritization
- Log analysis and pattern recognition
- Contextual clue evaluation for threat intelligence correlation
- Time-pressured decision making under realistic conditions

## About the Author

Sean Ibeziako - Cybersecurity student with a 3.8 GPA, pursuing CompTIA A+ and Security+ certifications. Experienced in IT support with a focus on security operations and incident response. Building hands-on projects to demonstrate practical SOC analyst skills while targeting entry-level SOC analyst positions.

- GitHub: [github.com/seanibeziako](https://github.com/seanibeziako)
