import sys
from datetime import datetime, timezone

# ANSI Escape Sequences
class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    BOLD_RED = "\033[1;31m"
    BOLD_GREEN = "\033[1;32m"
    BOLD_YELLOW = "\033[1;33m"
    BOLD_WHITE = "\033[1;37m"
    BOLD_CYAN = "\033[1;36m"

def get_severity_color(severity: str, use_color: bool) -> str:
    """Returns the ANSI color code matching the severity level."""
    if not use_color:
        return ""
    sev = severity.lower()
    if "high" in sev:
        return Color.BOLD_RED
    elif "medium" in sev:
        return Color.BOLD_YELLOW
    elif "low" in sev:
        return Color.BOLD_GREEN
    return Color.BOLD_WHITE

def get_risk_color(score: int, use_color: bool) -> str:
    """Returns the ANSI color code matching the risk score level."""
    if not use_color:
        return ""
    if score >= 75:
        return Color.BOLD_RED
    elif score >= 40:
        return Color.BOLD_YELLOW
    return Color.BOLD_GREEN

def generate_report(alert: dict, triage_result: dict, mitre_details: dict, use_color: bool = True) -> str:
    """
    Generates a professionally formatted SOC Alert Triage Report.
    
    Args:
        alert: The raw parsed alert.
        triage_result: The results dict from the TriageEngine.
        mitre_details: The MITRE details dict from get_mitre_details.
        use_color: Boolean flag to enable or disable ANSI color sequences.
        
    Returns:
        A string containing the formatted report.
    """
    b = Color.BOLD if use_color else ""
    r = Color.RESET if use_color else ""
    cyan = Color.CYAN if use_color else ""
    bold_white = Color.BOLD_WHITE if use_color else ""
    
    sev_color = get_severity_color(triage_result["severity"], use_color)
    risk_color = get_risk_color(triage_result["risk_score"], use_color)
    
    # Get timestamp or default to now
    timestamp_str = alert.get("timestamp")
    if not timestamp_str:
        timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    # Format MITRE technique string
    mitre_id = triage_result["mitre_id"]
    if mitre_id and mitre_id != "N/A":
        if use_color:
            mitre_str = (
                f"{Color.UNDERLINE}{Color.MAGENTA}{mitre_id}{r} - "
                f"{cyan}{mitre_details.get('name', 'Unknown')}{r} "
                f"(Tactic: {Color.BLUE}{', '.join(mitre_details.get('tactics', []))}{r})"
            )
        else:
            mitre_str = (
                f"{mitre_id} - {mitre_details.get('name', 'Unknown')} "
                f"(Tactic: {', '.join(mitre_details.get('tactics', []))})"
            )
    else:
        mitre_str = "N/A"
        
    # Recommendations formatting
    recs = triage_result.get("recommendations", [])
    rec_lines = []
    for idx, rec in enumerate(recs, 1):
        if use_color:
            rec_lines.append(f"{idx}. {cyan}{rec}{r}")
        else:
            rec_lines.append(f"{idx}. {rec}")
    recs_str = "\n".join(rec_lines)
    
    # Status formatting - always includes "Escalate to Analyst"
    status = "Escalate to Analyst"
    if use_color:
        if triage_result["severity"].lower() == "high":
            # Add blink attribute if high severity
            status = f"\033[5;1;31m{status}{r} (Immediate Priority)"
        else:
            status = f"{sev_color}{status}{r}"

    # Build the report string adhering to the requested layout
    report_title = f"{bold_white}================================================={r}\n"
    report_title += f"{bold_white}SOC ALERT TRIAGE REPORT{r}\n"
    report_title += f"{bold_white}======================={r}\n\n"
    
    report_body = (
        f"{b}Timestamp:{r} {timestamp_str}\n"
        f"{b}Alert Type:{r} {triage_result['rule_name']} ({alert.get('alert_id', 'N/A')})\n"
        f"{b}Severity:{r} {sev_color}{triage_result['severity']}{r}\n"
        f"{b}Risk Score:{r} {risk_color}{triage_result['risk_score']}/100{r}\n"
        f"{b}MITRE ATT&CK:{r} {mitre_str}\n"
        f"{b}Description:{r} {triage_result['description']}\n\n"
        f"{b}Investigation Recommendations:{r}\n"
        f"{recs_str}\n\n"
        f"{b}Status:{r}\n"
        f"{status}\n\n"
        f"{bold_white}================================================={r}"
    )
    
    return report_title + report_body
