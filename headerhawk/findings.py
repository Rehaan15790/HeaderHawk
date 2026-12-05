SEVERITIES = ("high", "medium", "low", "info")
ORDER = {severity: rank for rank, severity in enumerate(SEVERITIES)}
PENALTY = {"high": 25, "medium": 10, "low": 3, "info": 0}
MAX_PENALTY_PER_CHECK = 30
GRADES = [("A", 90), ("B", 80), ("C", 70), ("D", 60), ("F", 0)]


def finding(check, severity, message, fix=None):
    return {"check": check, "severity": severity, "message": message, "fix": fix}


def sort_findings(findings):
    return sorted(findings, key=lambda f: ORDER[f["severity"]])


def count_severities(findings):
    return {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}


def grade(findings):
    per_check = {}
    for f in findings:
        per_check[f["check"]] = per_check.get(f["check"], 0) + PENALTY[f["severity"]]
    score = max(0, 100 - sum(min(p, MAX_PENALTY_PER_CHECK) for p in per_check.values()))
    return score, next(letter for letter, minimum in GRADES if score >= minimum)
