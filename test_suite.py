import unittest
import os
import sys
import tempfile
import json

# Add src folder to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from parser import parse_alert_file, AlertParseError
from mitre_mapper import get_mitre_details
from triage_engine import TriageEngine
from report_generator import generate_report

class TestSOCAlertTriage(unittest.TestCase):
    
    def setUp(self):
        # Create a temp rules file for testing specific conditions
        self.temp_rules_fd, self.temp_rules_path = tempfile.mkstemp(suffix=".json")
        rules_data = [
            {
                "id": "RULE_TEST_01",
                "name": "Test Executed Command",
                "severity": "High",
                "mitre_id": "T1059.001",
                "condition": {
                    "field": "command_line",
                    "operator": "contains_any",
                    "values": ["danger", "malicious"]
                },
                "recommendations": ["Investigate command"]
            },
            {
                "id": "RULE_TEST_02",
                "name": "Test Brute Force",
                "severity": "Medium",
                "mitre_id": "T1110",
                "condition": {
                    "field": "failed_count",
                    "operator": "greater_than_or_equal",
                    "value": 3
                },
                "recommendations": ["Investigate failures"]
            }
        ]
        with os.fdopen(self.temp_rules_fd, 'w') as f:
            json.dump(rules_data, f)
            
        self.engine = TriageEngine(self.temp_rules_path)

    def tearDown(self):
        os.remove(self.temp_rules_path)

    def test_parser_valid_file(self):
        # Create a temp valid alert file
        fd, path = tempfile.mkstemp(suffix=".json")
        alert_data = {
            "alert_id": "ALT-TEST-01",
            "alert_name": "Test Alert",
            "source_host": "WS-TEST-01",
            "username": "t.user",
            "command_line": "powershell.exe running danger command"
        }
        with os.fdopen(fd, 'w') as f:
            json.dump(alert_data, f)
            
        try:
            parsed = parse_alert_file(path)
            self.assertEqual(parsed["alert_id"], "ALT-TEST-01")
            self.assertEqual(parsed["source_host"], "WS-TEST-01")
            self.assertIn("timestamp", parsed) # Default filled
        finally:
            os.remove(path)

    def test_parser_invalid_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, 'w') as f:
            f.write("{invalid_json: true")
            
        try:
            with self.assertRaises(AlertParseError):
                parse_alert_file(path)
        finally:
            os.remove(path)

    def test_parser_missing_fields(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        alert_data = {
            "alert_name": "Missing ID Alert"
        }
        with os.fdopen(fd, 'w') as f:
            json.dump(alert_data, f)
            
        try:
            with self.assertRaises(AlertParseError):
                parse_alert_file(path)
        finally:
            os.remove(path)

    def test_triage_engine_match_contains_any(self):
        alert = {
            "alert_id": "ALT-01",
            "alert_name": "Danger Activity",
            "command_line": "some danger command"
        }
        result = self.engine.triage(alert)
        self.assertTrue(result["rule_matched"])
        self.assertEqual(result["rule_id"], "RULE_TEST_01")
        self.assertEqual(result["severity"], "High")

    def test_triage_engine_match_greater_than_or_equal(self):
        alert = {
            "alert_id": "ALT-02",
            "alert_name": "Failed Logins",
            "failed_count": 5
        }
        result = self.engine.triage(alert)
        self.assertTrue(result["rule_matched"])
        self.assertEqual(result["rule_id"], "RULE_TEST_02")
        self.assertEqual(result["severity"], "Medium")

    def test_triage_engine_no_match(self):
        alert = {
            "alert_id": "ALT-03",
            "alert_name": "Normal Event",
            "command_line": "safe command"
        }
        result = self.engine.triage(alert)
        self.assertFalse(result["rule_matched"])
        self.assertEqual(result["severity"], "Low")
        self.assertEqual(result["mitre_id"], "N/A")

    def test_risk_score_calculation(self):
        # Base High = 80. Critical host adds 15. Admin username adds 10. Max capped at 100.
        alert = {
            "source_host": "SRV-DC-01",
            "username": "admin"
        }
        score = self.engine.calculate_risk_score(alert, "High")
        self.assertEqual(score, 100)
        
        # Base Low = 20. Normal user, normal host.
        alert2 = {
            "source_host": "WS-USER-01",
            "username": "j.doe"
        }
        score2 = self.engine.calculate_risk_score(alert2, "Low")
        self.assertEqual(score2, 20)

    def test_mitre_mapper_known_id(self):
        details = get_mitre_details("T1059.001")
        self.assertEqual(details["name"], "PowerShell")
        self.assertIn("Execution", details["tactics"])

    def test_mitre_mapper_unknown_id(self):
        details = get_mitre_details("T9999")
        self.assertEqual(details["name"], "Unknown ATT&CK Technique")
        self.assertIn("https://attack.mitre.org/techniques/T9999/", details["url"])

    def test_report_generation(self):
        alert = {
            "alert_id": "ALT-TEST",
            "timestamp": "2026-06-23T11:45:00Z"
        }
        triage_result = {
            "rule_matched": True,
            "rule_name": "Test Rule",
            "severity": "High",
            "risk_score": 90,
            "mitre_id": "T1059.001",
            "description": "Test description",
            "recommendations": ["Action 1", "Action 2"]
        }
        mitre_details = {
            "name": "PowerShell",
            "tactics": ["Execution"]
        }
        
        report = generate_report(alert, triage_result, mitre_details, use_color=False)
        self.assertIn("SOC ALERT TRIAGE REPORT", report)
        self.assertIn("Severity: High", report)
        self.assertIn("Risk Score: 90/100", report)
        self.assertIn("Escalate to Analyst", report)

if __name__ == "__main__":
    unittest.main()
