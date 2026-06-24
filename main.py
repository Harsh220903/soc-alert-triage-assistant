import os
import sys
import argparse

# Add 'src' directory to sys.path to allow clean imports
current_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.join(current_dir, 'src')
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

from parser import parse_alert_file, AlertParseError
from triage_engine import TriageEngine
from mitre_mapper import get_mitre_details
from report_generator import generate_report

def main():
    parser = argparse.ArgumentParser(
        description="SOC Alert Triage Assistant - Classifies, evaluates risk, maps MITRE ATT&CK, and recommends next steps for security alerts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 main.py alerts/powershell.json
  python3 main.py alerts/brute_force.json --no-color
  python3 main.py alerts/suspicious_dns.json --rules custom_rules.json
"""
    )
    parser.add_argument(
        "alert_file",
        help="Path to the JSON security alert file to triage."
    )
    parser.add_argument(
        "--rules",
        default=os.path.join(current_dir, "data", "rules.json"),
        help="Path to the detection rules JSON file. (Default: data/rules.json)"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color formatting in the report output."
    )
    
    args = parser.parse_args()
    use_color = not args.no_color
    
    # Check if color is disabled by standard env vars (e.g. NO_COLOR)
    if os.environ.get("NO_COLOR"):
        use_color = False
        
    try:
        # 1. Parse and validate the alert file
        alert = parse_alert_file(args.alert_file)
        
        # 2. Initialize the triage engine and evaluate the alert
        engine = TriageEngine(args.rules)
        triage_result = engine.triage(alert)
        
        # 3. Retrieve MITRE ATT&CK mapping context
        mitre_details = get_mitre_details(triage_result["mitre_id"])
        
        # 4. Generate the analyst report
        report = generate_report(alert, triage_result, mitre_details, use_color=use_color)
        
        # 5. Output report to standard output
        print(report)
        
    except AlertParseError as e:
        # Handle invalid alert formats gracefully
        error_msg = f"Alert Parsing Error: {str(e)}"
        if use_color:
            print(f"\033[1;31m[ERROR] {error_msg}\033[0m", file=sys.stderr)
        else:
            print(f"[ERROR] {error_msg}", file=sys.stderr)
        sys.exit(1)
        
    except FileNotFoundError as e:
        error_msg = str(e)
        if use_color:
            print(f"\033[1;31m[ERROR] {error_msg}\033[0m", file=sys.stderr)
        else:
            print(f"[ERROR] {error_msg}", file=sys.stderr)
        sys.exit(1)
        
    except Exception as e:
        # Handle unexpected errors
        error_msg = f"An unexpected error occurred: {str(e)}"
        if use_color:
            print(f"\033[1;31m[CRITICAL] {error_msg}\033[0m", file=sys.stderr)
        else:
            print(f"[CRITICAL] {error_msg}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
