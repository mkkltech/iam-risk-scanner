import os
from jinja2.sandbox import SandboxedEnvironment
from jinja2 import FileSystemLoader

RISK_EMOJI = {
    "HIGH": "🔴",
    "MEDIUM": "🟡",
    "LOW": "🟢"
}

_TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")


def get_overall_risk(findings):
    if not findings:
        return None
    risk_levels = [finding["risk"] for finding in findings]
    if "HIGH" in risk_levels:
        return "HIGH"
    if "MEDIUM" in risk_levels:
        return "MEDIUM"
    return "LOW"


def _mitre_link(mitre_id):
    """Return a markdown link for a MITRE ATT&CK technique ID."""
    parts = mitre_id.split(".")
    path = parts[0] + "/" + parts[1] if len(parts) == 2 else parts[0]
    return "[" + mitre_id + "](https://attack.mitre.org/techniques/" + path + "/)"


def _short_path(filepath):
    """Return parent_dir/filename for compact display (e.g. infra/main.tf)"""
    parts = filepath.replace("\\", "/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]


def _source_suffix(source):
    if source == "Rhino Security Labs":
        return " *(via [Rhino Security Labs](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/))*"
    if source == "AWS":
        return " *(via [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html))*"
    return ""


def _prepare_finding(finding):
    """Convert a raw finding dict into a template-ready dict with pre-formatted strings."""
    mitre = finding.get("mitre")
    mitre_suffix = " · *MITRE " + _mitre_link(mitre) + "*" if mitre else ""
    base_desc = "⚡ " + finding["description"] if finding["type"] == "combo" else finding["description"]
    description = base_desc + _source_suffix(finding.get("source")) + mitre_suffix

    files = finding.get("files", [])
    file_display = ", ".join("`" + _short_path(fp) + "`" for fp in files) if files else "—"
    badge = "🆕" if finding.get("new") else "*(pre-existing)*"
    risk = finding["risk"]

    return {
        "risk": risk,
        "risk_emoji": RISK_EMOJI.get(risk, ""),
        "display": finding["display"],
        "badge": badge,
        "file_display": file_display,
        "description": description,
    }


def _prepare_context(diff, findings, files_scanned):
    """Build the template context dict from diff and findings data."""
    overall_risk = get_overall_risk(findings)
    if overall_risk:
        risk_display = RISK_EMOJI.get(overall_risk, "") + " " + overall_risk
    else:
        risk_display = "✅ None"

    sorted_findings = []
    for risk_level in ("HIGH", "MEDIUM", "LOW"):
        for finding in findings:
            if finding["risk"] == risk_level:
                sorted_findings.append(_prepare_finding(finding))

    return {
        "files_scanned": files_scanned,
        "added_count": len(diff["added"]) if diff["added"] else "—",
        "removed_count": len(diff["removed"]) if diff["removed"] else "—",
        "risk_display": risk_display,
        "added_actions": sorted(diff["added"]),
        "removed_actions": sorted(diff["removed"]),
        "findings": sorted_findings,
    }


def generate_report(diff, findings, files_scanned=0):
    env = SandboxedEnvironment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
    )
    env.filters["backtick"] = lambda value: "`" + value + "`"
    context = _prepare_context(diff, findings, files_scanned)
    return env.get_template("report.j2").render(**context).rstrip()
