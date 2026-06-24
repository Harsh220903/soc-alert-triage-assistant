MITRE_ATTACK_DATABASE = {
    "T1059.001": {
        "name": "PowerShell",
        "parent_technique": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "description": "Adversaries may use PowerShell to execute commands and scripts. PowerShell is a powerful interactive command-line interface and scripting environment integrated into Windows."
    },
    "T1110": {
        "name": "Brute Force",
        "parent_technique": "Brute Force",
        "tactics": ["Credential Access"],
        "url": "https://attack.mitre.org/techniques/T1110/",
        "description": "Adversaries may use brute force techniques to attempt access to accounts. This can involve guessing passwords systematically."
    },
    "T1071.004": {
        "name": "DNS",
        "parent_technique": "Application Layer Protocol",
        "tactics": ["Command and Control"],
        "url": "https://attack.mitre.org/techniques/T1071/004/",
        "description": "Adversaries may communicate using the Domain Name System (DNS) application layer protocol to bypass network security controls."
    },
    "T1136": {
        "name": "Create Account",
        "parent_technique": "Create Account",
        "tactics": ["Persistence"],
        "url": "https://attack.mitre.org/techniques/T1136/",
        "description": "Adversaries may create an account to maintain access to victim systems. This can include local or domain accounts."
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "parent_technique": "OS Credential Dumping",
        "tactics": ["Credential Access"],
        "url": "https://attack.mitre.org/techniques/T1003/",
        "description": "Adversaries may dump credentials to obtain account login and credential material, often to perform lateral movement."
    }
}

def get_mitre_details(technique_id: str) -> dict:
    """
    Returns information about a MITRE ATT&CK technique by its ID.
    
    Args:
        technique_id: The MITRE ATT&CK technique ID (e.g. 'T1059.001').
        
    Returns:
        A dictionary containing mapping information: name, tactics, url, description.
    """
    cleaned_id = technique_id.strip().upper()
    if cleaned_id in MITRE_ATTACK_DATABASE:
        return MITRE_ATTACK_DATABASE[cleaned_id]
        
    # Generic fallback if not in database
    base_id = cleaned_id.split('.')[0]
    return {
        "name": "Unknown ATT&CK Technique",
        "parent_technique": "Unknown",
        "tactics": ["Unknown Tactic"],
        "url": f"https://attack.mitre.org/techniques/{base_id}/",
        "description": f"No details found for technique {cleaned_id}."
    }
