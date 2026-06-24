import json
import os
from typing import List, Dict, Optional, Tuple

class TriageEngine:
    def __init__(self, rules_path: str):
        """
        Initializes the triage engine and loads detection rules.
        
        Args:
            rules_path: Path to the rules.json file.
        """
        self.rules_path = rules_path
        self.rules = self._load_rules()
        
    def _load_rules(self) -> List[Dict]:
        """Loads and parses the rules JSON file."""
        if not os.path.exists(self.rules_path):
            raise FileNotFoundError(f"Rules configuration file not found at: {self.rules_path}")
        try:
            with open(self.rules_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            raise ValueError(f"Failed to load rules: {str(e)}")
            
    def _evaluate_condition(self, alert: Dict, condition: Dict) -> bool:
        """
        Evaluates a rule condition against an alert.
        
        Args:
            alert: The parsed alert dictionary.
            condition: The condition dictionary specifying field, operator, and values.
            
        Returns:
            True if the condition is satisfied, False otherwise.
        """
        field = condition.get("field")
        operator = condition.get("operator")
        
        if field not in alert:
            return False
            
        alert_val = alert[field]
        
        if operator == "contains_any":
            target_vals = condition.get("values", [])
            alert_val_str = str(alert_val).lower()
            return any(val.lower() in alert_val_str for val in target_vals)
            
        elif operator == "ends_with_any":
            target_vals = condition.get("values", [])
            alert_val_str = str(alert_val).lower()
            return any(alert_val_str.endswith(val.lower()) for val in target_vals)
            
        elif operator == "greater_than_or_equal":
            target_val = condition.get("value")
            try:
                return float(alert_val) >= float(target_val)
            except (ValueError, TypeError):
                return False
                
        elif operator == "equals":
            target_val = condition.get("value")
            if isinstance(alert_val, str) and isinstance(target_val, str):
                return alert_val.strip().lower() == target_val.strip().lower()
            elif isinstance(alert_val, (int, float)) and isinstance(target_val, (int, float)):
                return alert_val == target_val
            else:
                return str(alert_val) == str(target_val)
                
        return False

    def calculate_risk_score(self, alert: Dict, severity: str) -> int:
        """
        Calculates a dynamic risk score between 0 and 100 based on severity and alert context.
        
        Args:
            alert: The alert dictionary.
            severity: The classified severity ('Low', 'Medium', 'High').
            
        Returns:
            An integer between 0 and 100.
        """
        # Base score by severity
        base_scores = {
            "high": 80,
            "medium": 50,
            "low": 20
        }
        score = base_scores.get(severity.lower(), 20)
        
        # Contextual Adjustments
        
        # 1. Critical Host Check (e.g., Domain Controllers, Database Servers, Production servers)
        host = str(alert.get("source_host", "")).lower()
        if any(keyword in host for keyword in ["srv", "dc", "db", "prod"]):
            score += 15
            
        # 2. Privileged User Check
        user = str(alert.get("username", "")).lower()
        if any(keyword in user for keyword in ["admin", "root", "system"]):
            score += 10
            
        # 3. Parameter-specific scalers
        # 3a. Failed login scaling
        if "failed_login_count" in alert:
            try:
                count = int(alert["failed_login_count"])
                score += min(count * 2, 15)  # Add up to 15 points for extreme failed logins
            except (ValueError, TypeError):
                pass
                
        # 3b. Command line length scaling (longer commands can indicate obfuscation/complex payloads)
        if "command_line" in alert:
            cmd = str(alert["command_line"])
            score += min(len(cmd) // 20, 10) # Add up to 10 points for very long commands
            
        # Bound score between 0 and 100
        return max(0, min(100, score))

    def triage(self, alert: Dict) -> Dict:
        """
        Triages the alert against the rule set.
        
        Args:
            alert: The parsed alert dictionary.
            
        Returns:
            A dictionary containing the triage results.
        """
        matched_rule = None
        
        for rule in self.rules:
            condition = rule.get("condition", {})
            if self._evaluate_condition(alert, condition):
                matched_rule = rule
                break
                
        if matched_rule:
            severity = matched_rule.get("severity", "Medium")
            mitre_id = matched_rule.get("mitre_id", "N/A")
            description = matched_rule.get("description", "No description available.")
            recommendations = matched_rule.get("recommendations", [])
            rule_name = matched_rule.get("name", "Unknown Rule")
            rule_id = matched_rule.get("id")
            rule_matched = True
        else:
            # Fallback/Unclassified Alert
            severity = "Low"
            mitre_id = "N/A"
            description = f"Generic or unclassified alert matching name: {alert.get('alert_name', 'Unknown')}"
            recommendations = [
                "Investigate raw logs associated with the reporting endpoint.",
                "Verify if the observed activity matches the user's historical baseline.",
                "Check for concurrent alerts on the same host."
            ]
            rule_name = "Default Unmatched Triage Rule"
            rule_id = "RULE_FALLBACK"
            rule_matched = False
            
        risk_score = self.calculate_risk_score(alert, severity)
        
        return {
            "rule_matched": rule_matched,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "severity": severity,
            "mitre_id": mitre_id,
            "description": description,
            "recommendations": recommendations,
            "risk_score": risk_score
        }
