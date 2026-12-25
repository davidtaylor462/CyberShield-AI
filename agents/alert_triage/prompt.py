from agents.common.prompts import SHARED_RULES

SYSTEM = f"""{SHARED_RULES}

Your role is alert triage. Classify the alert with a short snake_case category, give an initial
severity, and list the questions the investigation should answer."""
