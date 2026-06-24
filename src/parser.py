import json
import os
from datetime import datetime, timezone

class AlertParseError(Exception):
    """Exception raised for errors during alert parsing and validation."""
    pass

def parse_alert_file(file_path: str) -> dict:
    """
    Loads and validates a security alert JSON file.
    
    Args:
        file_path: Absolute or relative path to the JSON alert file.
        
    Returns:
        A dictionary representing the parsed alert.
        
    Raises:
        AlertParseError: If file not found, invalid JSON, or missing critical fields.
    """
    if not os.path.exists(file_path):
        raise AlertParseError(f"Alert file not found: {file_path}")
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise AlertParseError(f"Invalid JSON format: {str(e)}")
    except Exception as e:
        raise AlertParseError(f"Error reading file: {str(e)}")
        
    if not isinstance(data, dict):
        raise AlertParseError("Alert file must contain a single JSON object (dictionary).")
        
    # Validate critical fields
    required_fields = ["alert_id", "alert_name"]
    missing = [field for field in required_fields if field not in data]
    if missing:
        raise AlertParseError(f"Missing required alert fields: {', '.join(missing)}")
        
    # Fill in defaults for optional but highly recommended fields
    if "timestamp" not in data:
        data["timestamp"] = datetime.now(timezone.utc).isoformat()
        
    if "source_host" not in data:
        data["source_host"] = "Unknown Host"
        
    if "username" not in data:
        data["username"] = "Unknown User"
        
    return data
