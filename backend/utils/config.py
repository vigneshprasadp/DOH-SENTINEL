"""
utils/config.py

Configuration parameters for DoH Sentinel, including threat thresholds,
escalation rules, and response mappings. Designed for easy integration
with environment variables or external YAML files in the future.
"""

import os

# Threat Thresholds
RISK_THRESHOLDS = {
    "Low": float(os.getenv("DOH_THRESH_LOW", 0.0)),
    "Medium": float(os.getenv("DOH_THRESH_MEDIUM", 0.4)),
    "High": float(os.getenv("DOH_THRESH_HIGH", 0.7)),
    "Critical": float(os.getenv("DOH_THRESH_CRITICAL", 0.9))
}

# Response Mappings
RESPONSE_MAPPING = {
    "Low": "allow",
    "Medium": "monitor",
    "High": "block",
    "Critical": "terminate session" # Escalation may push this to quarantine
}

# Escalation Configuration
ESCALATION_RULES = {
    "medium_to_high_count": int(os.getenv("ESCALATION_MED_HIGH", 3)), # 3 Mediums = 1 High
    "high_to_quarantine_count": int(os.getenv("ESCALATION_HIGH_QUARANTINE", 2)), # 2 Highs = Quarantine
    "correlation_timeout_sec": float(os.getenv("ESCALATION_TIMEOUT", 120.0)) # 2 mins to forget correlation
}
