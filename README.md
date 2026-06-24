# SOC Alert Triage Assistant

A lightweight, dependency-free Python CLI tool designed to simulate a SOC (Security Operations Center) Level-1 analyst alert triage workflow. It parses incoming security alert JSON files, runs them against a local detection rules library, computes dynamic risk scores, maps matching techniques to the MITRE ATT&CK framework, and generates actionable investigation recommendations in a highly structured terminal report.

---

## Features

- **Rule-based Classification**: Evaluates alerts against configurable rule conditions (`contains_any`, `ends_with_any`, `greater_than_or_equal`, `equals`).
- **Dynamic Risk Scoring (0-100)**: Calculates risk scores based on rule severity and alert context (e.g., critical host server indicators, high-privilege usernames, payload/failed-attempt scaling).
- **MITRE ATT&CK Mapping**: Maps alerts to official MITRE ATT&CK techniques, providing parent tactics, technique names, and reference URLs.
- **Investigative Recommendations**: Provides custom, rule-specific step-by-step guidance for analysts.
- **Colorized Terminal Output**: Leverages native ANSI escape sequences (macOS compatible, zero external libraries) to produce beautiful, colored reports.
- **Graceful Error Handling**: Detects and explains file-access issues, invalid JSON formats, or missing required fields.

---

## Architecture

The utility uses a modular architecture using only standard Python libraries:

```mermaid
graph TD
    A[CLI Input / CLI Args] --> B[Alert Parser]
    B -->|Parse & Validate| C[Triage Engine]
    D[(Detection Rules: rules.json)] -->|Load Rules| C
    C -->|Classify & Risk Score| E[MITRE Mapper]
    E -->|Lookup Technique Info| F[Report Generator]
    F -->|Format ANSI Colors| G[Terminal Display / Output]
```

- **`main.py`**: CLI entry point and orchestration layer.
- **`src/parser.py`**: Handles file system reads, JSON validation, and field consistency checks.
- **`src/triage_engine.py`**: Core detection module. Resolves rules and determines risk scores.
- **`src/mitre_mapper.py`**: A lookup layer containing mappings for standard detection techniques.
- **`src/report_generator.py`**: The presentation layer formatting text outputs and colors.

---

## Installation

### Prerequisites
- Python 3.11 or higher installed on your macOS system.
- Zero dependencies are needed (only standard libraries are used).

### Setup
1. Clone or extract the project directory.
2. Open your terminal and navigate to the project directory:
   ```bash
   cd soc-alert-triage-assistant
   ```

---

## Usage

Run the program by passing the path to a JSON alert file as a positional argument:

```bash
python3 main.py <path_to_alert_json>
```

### Options
* `--rules`: Specify a custom path to a rules JSON file (defaults to `data/rules.json`).
* `--no-color`: Disable ANSI color formatting (useful when output is piped or saved to a file).

### Examples
```bash
# Triage the Encoded PowerShell alert
python3 main.py alerts/powershell.json

# Triage brute-force alert with color formatting disabled
python3 main.py alerts/brute_force.json --no-color
```

---

## Example Input & Output

### Example Input (`alerts/powershell.json`)
```json
{
  "alert_id": "ALT-2026-001",
  "timestamp": "2026-06-23T11:45:00Z",
  "alert_name": "PowerShell Command Execution",
  "source_host": "WS-FIN-092",
  "username": "j.doe",
  "command_line": "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand SUVYIChOZXctT2JqZWN0IE5ldC5XZWJDbGllbnQpLkRvd25sb2FkU3RyaW5nKCdodHRwOi8vbWFsaWNpb3VzLWMyLm5ldC9wYXlsb2FkLnBzMScp"
}
```

### Example Output (Raw Terminal Report)
```text
=================================================
SOC ALERT TRIAGE REPORT
=======================

Timestamp: 2026-06-23T11:45:00Z
Alert Type: Encoded PowerShell Execution (ALT-2026-001)
Severity: High
Risk Score: 87/100
MITRE ATT&CK: T1059.001 - PowerShell (Tactic: Execution)
Description: Detection of encoded PowerShell command execution, often used to bypass security controls.

Investigation Recommendations:
1. Retrieve and decode the encoded PowerShell command payload.
2. Check the parent process that spawned PowerShell to verify legitimacy.
3. Inspect host network connections initiated by the PowerShell process.
4. Identify the user account under which the command was executed.

Status:
Escalate to Analyst

=================================================
```

---

## MITRE Mapping Table

| Rule Name | Technique ID | Technique Name | Tactic | Reference URL |
| :--- | :--- | :--- | :--- | :--- |
| **Encoded PowerShell** | `T1059.001` | PowerShell | Execution | [T1059.001 URL](https://attack.mitre.org/techniques/T1059/001/) |
| **Brute Force Login** | `T1110` | Brute Force | Credential Access | [T1110 URL](https://attack.mitre.org/techniques/T1110/) |
| **Suspicious DNS Query** | `T1071.004` | DNS | Command & Control | [T1071.004 URL](https://attack.mitre.org/techniques/T1071/004/) |
| **New Admin Account** | `T1136` | Create Account | Persistence | [T1136 URL](https://attack.mitre.org/techniques/T1136/) |
| **Credential Dumping** | `T1003` | OS Credential Dumping | Credential Access | [T1003 URL](https://attack.mitre.org/techniques/T1003/) |

---

## Sample Screenshots

Below is a visualization of the professional colorized terminal report generated by the tool:

![SOC Alert Triage Report](screenshot.png)

---

## Future Improvements

1. **Rule Engine Extensions**: Support logical logical operators (`AND`/`OR`) and regex matching inside conditions.
2. **SIEM / Webhook Integrations**: Add an option to automatically send escalated alerts to a Slack channel or webhook endpoint.
3. **Decoders**: Build automatic base64 decoders directly in the CLI for PowerShell commands to save analysts' triage time.
4. **Local Lookup Cache**: Cache updated MITRE ATT&CK JSON database locally to resolve techniques offline with complete sub-technique maps.
