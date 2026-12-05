import json
from datetime import date
from urllib.parse import urlparse

from .findings import SEVERITIES, sort_findings
from .rules import RULES

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

CONFIG_NAME = ".headerhawk.toml"
EMPTY_CONFIG = {"ignore": [], "severity": {}}
IGNORE_KEYS = {"id", "reason", "until", "site"}


class PolicyError(Exception):
    pass


def check_rule(path, rule_id):
    if rule_id not in RULES:
        raise PolicyError(f"{path}: unknown rule ID '{rule_id}' (see docs/rules.md)")


def parse_ignore(path, entry):
    if not isinstance(entry, dict):
        raise PolicyError(f"{path}: each [[ignore]] entry needs id and reason")
    unknown = set(entry) - IGNORE_KEYS
    if unknown:
        raise PolicyError(f"{path}: unknown key '{sorted(unknown)[0]}' in [[ignore]] (use id, reason, until or site)")
    check_rule(path, entry.get("id"))
    if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
        raise PolicyError(f"{path}: ignoring {entry['id']} needs a reason")
    until = entry.get("until")
    if isinstance(until, str):
        try:
            until = date.fromisoformat(until)
        except ValueError:
            raise PolicyError(f"{path}: until for {entry['id']} must be a date like 2027-06-30") from None
    elif until is not None and type(until) is not date:
        raise PolicyError(f"{path}: until for {entry['id']} must be a date like 2027-06-30")
    site = entry.get("site")
    if site is not None and not isinstance(site, str):
        raise PolicyError(f"{path}: site for {entry['id']} must be a host name like example.com")
    return {"id": entry["id"], "reason": entry["reason"].strip(), "until": until, "site": site and site.lower()}


def load_config(path):
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError as e:
        raise PolicyError(f"Could not read {path}: {e.strerror}") from None
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{path} is not valid TOML: {e}") from None
    unknown = set(data) - {"ignore", "severity"}
    if unknown:
        raise PolicyError(f"{path}: unknown setting '{sorted(unknown)[0]}' (use [[ignore]] or [severity])")
    if not isinstance(data.get("ignore", []), list) or not isinstance(data.get("severity", {}), dict):
        raise PolicyError(f"{path}: write ignore rules as [[ignore]] tables and severities under [severity]")
    for rule_id, severity in data.get("severity", {}).items():
        check_rule(path, rule_id)
        if severity not in SEVERITIES:
            raise PolicyError(f"{path}: severity for {rule_id} must be one of {', '.join(SEVERITIES)}")
    return {"ignore": [parse_ignore(path, e) for e in data.get("ignore", [])], "severity": dict(data.get("severity", {}))}


def apply_config(report, config, today=None):
    today = today or date.today()
    host = (urlparse(report["target"]).hostname or "").lower()
    kept, ignored, warnings = [], [], []
    for f in report["findings"]:
        rule = next((i for i in config["ignore"] if i["id"] == f["id"] and i["site"] in (None, host)), None)
        if rule and rule["until"] and rule["until"] < today:
            warnings.append(f"The ignore rule for {f['id']} expired on {rule['until']}, so the finding is reported again")
            rule = None
        if rule:
            ignored.append({**f, "reason": rule["reason"]})
        else:
            kept.append({**f, "severity": config["severity"].get(f["id"], f["severity"])})
    report["findings"], report["ignored"] = sort_findings(kept), ignored
    return list(dict.fromkeys(warnings))


def load_baseline(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as e:
        raise PolicyError(f"Could not read {path}: {e.strerror}") from None
    except ValueError:
        raise PolicyError(f"{path} is not a JSON report saved with -o") from None
    reports = data.get("reports", [data]) if isinstance(data, dict) else None
    if not isinstance(reports, list):
        raise PolicyError(f"{path} is not a JSON report saved with -o")
    baseline = {}
    for report in reports:
        if not isinstance(report, dict) or "target" not in report:
            raise PolicyError(f"{path} is not a JSON report saved with -o")
        if "error" in report:
            continue
        current, ignored = report.get("findings", []), report.get("ignored", [])
        if any("fingerprint" not in f for f in current + ignored):
            raise PolicyError(f"{path} was saved by HeaderHawk 0.5 or older. Save a new baseline with this version")
        baseline[report["target"]] = ({f["fingerprint"] for f in current + ignored}, current)
    return baseline


def compare(report, base):
    seen, previous = base or (set(), [])
    now = {f["fingerprint"] for f in report["findings"] + report.get("ignored", [])}
    for f in report["findings"]:
        f["new"] = f["fingerprint"] not in seen
    report["fixed"] = [f for f in previous if f["fingerprint"] not in now]
