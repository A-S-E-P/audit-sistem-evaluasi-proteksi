"""Analisis Standar Keamanan — A.S.E.P. (OWASP Top 10:2021, CWE, CVE, MITRE ATT&CK, CVSS v3.1)."""

from __future__ import annotations

import math
import re
from typing import Any

OWASP_TOP_10_2021 = [
    ("A01:2021", "Broken Access Control"),
    ("A02:2021", "Cryptographic Failures"),
    ("A03:2021", "Injection"),
    ("A04:2021", "Insecure Design"),
    ("A05:2021", "Security Misconfiguration"),
    ("A06:2021", "Vulnerable and Outdated Components"),
    ("A07:2021", "Identification and Authentication Failures"),
    ("A08:2021", "Software and Data Integrity Failures"),
    ("A09:2021", "Security Logging and Monitoring Failures"),
    ("A10:2021", "Server-Side Request Forgery (SSRF)"),
]

CWE_NAMES: dict[str, str] = {
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (XSS)",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command (SQLi)",
    "CWE-284": "Improper Access Control",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-497": "Exposure of Sensitive System Information to an Unauthorized Control Sphere",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File or Directory",
    "CWE-601": "URL Redirection to Untrusted Site (Open Redirect)",
    "CWE-613": "Insufficient Session Expiration / Session Cache Exposure",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-778": "Insufficient Logging",
    "CWE-799": "Improper Control of Interaction Frequency",
    "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1021": "Improper Restriction of Rendered UI Layers or Frames (Clickjacking)",
    "CWE-1104": "Use of Unmaintained Third Party Components",
}

MITRE_TACTICS: dict[str, str] = {
    "T1040": "Credential Access / Discovery",
    "T1059": "Execution",
    "T1078": "Initial Access / Persistence",
    "T1083": "Discovery",
    "T1090": "Command and Control",
    "T1110": "Credential Access",
    "T1185": "Collection",
    "T1189": "Initial Access",
    "T1190": "Initial Access",
    "T1195": "Initial Access",
    "T1499": "Impact",
    "T1539": "Credential Access",
    "T1550": "Defense Evasion / Lateral Movement",
    "T1552": "Credential Access",
    "T1557": "Credential Access / Collection",
    "T1562": "Defense Evasion",
    "T1566": "Initial Access",
    "T1592": "Reconnaissance",
}

_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.00},
    "I": {"H": 0.56, "L": 0.22, "N": 0.00},
    "A": {"H": 0.56, "L": 0.22, "N": 0.00},
}


def _roundup_cvss(value: float) -> float:
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss_severity_rating(score: float) -> str:
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def calculate_cvss_v31(vector: str) -> dict[str, Any] | None:
    """Hitung Base Score CVSS v3.1 resmi (FIRST.org) dari string vektor."""
    if not vector or not vector.startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, _, v = part.partition(":")
            metrics[k.strip().upper()] = v.strip().upper()
    if not all(k in metrics for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")):
        return None
    try:
        scope = metrics["S"]
        av = _CVSS_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS_WEIGHTS["AC"][metrics["AC"]]
        pr = _CVSS_WEIGHTS["PR_C" if scope == "C" else "PR_U"][metrics["PR"]]
        ui = _CVSS_WEIGHTS["UI"][metrics["UI"]]
        c = _CVSS_WEIGHTS["C"][metrics["C"]]
        i = _CVSS_WEIGHTS["I"][metrics["I"]]
        a = _CVSS_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base_score = 0.0
    elif scope == "U":
        base_score = _roundup_cvss(min(impact + exploitability, 10.0))
    else:
        base_score = _roundup_cvss(min(1.08 * (impact + exploitability), 10.0))

    return {
        "vector": vector,
        "base_score": round(base_score, 1),
        "severity": cvss_severity_rating(base_score),
        "metrics": metrics,
    }


def _extract_owasp_code(category: str) -> str:
    m = re.search(r"A\d{2}:2021", category or "")
    return m.group(0) if m else (category or "UNKNOWN")


def _mitre_tactic(technique_str: str) -> tuple[str, str, str]:
    tid, _, tname = technique_str.partition(" - ")
    tid = tid.strip()
    tname = tname.strip() or tid
    tactic = MITRE_TACTICS.get(tid.split(".")[0], "Security Exposure")
    return tid, tname, tactic


def build_standards_analysis(
    findings: list[dict],
    rules: list[dict],
    context: str,
) -> dict[str, Any]:
    """Bangun ringkasan analitik terstruktur untuk OWASP, CWE, MITRE ATT&CK, CVSS v3.1, dan CVE."""
    owasp_matrix: list[dict[str, Any]] = []
    for code, title in OWASP_TOP_10_2021:
        cat_rules = [r for r in rules if _extract_owasp_code(r.get("owasp_category", "")) == code]
        applicable_rules = [
            r for r in cat_rules
            if not (r.get("applicable_contexts") or []) or context in (r.get("applicable_contexts") or [])
        ]
        cat_findings = [f for f in findings if _extract_owasp_code(f.get("owasp_category", "")) == code]
        max_cvss = max((float(f.get("cvss_score") or 0.0) for f in cat_findings), default=0.0)
        status = "vulnerable" if cat_findings else ("pass" if applicable_rules else "not_applicable")
        owasp_matrix.append(
            {
                "code": code,
                "title": title,
                "rules_total": len(cat_rules),
                "rules_tested": len(applicable_rules),
                "findings_count": len(cat_findings),
                "max_cvss": round(max_cvss, 1),
                "status": status,
            }
        )

    cwe_map: dict[str, dict[str, Any]] = {}
    for f in findings:
        cwe_id = (f.get("cwe") or "").strip()
        if not cwe_id:
            continue
        num = re.sub(r"[^0-9]", "", cwe_id)
        if cwe_id not in cwe_map:
            cwe_map[cwe_id] = {
                "cwe": cwe_id,
                "name": CWE_NAMES.get(cwe_id, f.get("name", "")),
                "count": 0,
                "max_cvss": 0.0,
                "severities": [],
                "url": f"https://cwe.mitre.org/data/definitions/{num}.html" if num else "",
            }
        cwe_map[cwe_id]["count"] += 1
        cwe_map[cwe_id]["max_cvss"] = max(cwe_map[cwe_id]["max_cvss"], float(f.get("cvss_score") or 0.0))
        sev = f.get("severity", "info")
        if sev not in cwe_map[cwe_id]["severities"]:
            cwe_map[cwe_id]["severities"].append(sev)

    mitre_map: dict[str, dict[str, Any]] = {}
    for f in findings:
        for tech in f.get("mitre_attack") or []:
            tid, tname, tactic = _mitre_tactic(tech)
            if tid not in mitre_map:
                mitre_map[tid] = {
                    "technique_id": tid,
                    "name": tname,
                    "tactic": tactic,
                    "count": 0,
                    "related_rules": [],
                    "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                }
            mitre_map[tid]["count"] += 1
            rid = f.get("rule_id")
            if rid and rid not in mitre_map[tid]["related_rules"]:
                mitre_map[tid]["related_rules"].append(rid)

    cvss_scores = [float(f.get("cvss_score") or 0.0) for f in findings]
    max_cvss = round(max(cvss_scores), 1) if cvss_scores else 0.0
    avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else 0.0

    cve_map: dict[str, dict[str, Any]] = {}
    for f in findings:
        for cve_id in f.get("cve_references") or []:
            if cve_id not in cve_map:
                cve_map[cve_id] = {
                    "cve": cve_id,
                    "related_rules": [],
                    "owasp_category": f.get("owasp_category", ""),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
            rid = f.get("rule_id")
            if rid and rid not in cve_map[cve_id]["related_rules"]:
                cve_map[cve_id]["related_rules"].append(rid)

    return {
        "owasp_top_10": owasp_matrix,
        "cwe_summary": sorted(cwe_map.values(), key=lambda x: (-x["max_cvss"], -x["count"])),
        "mitre_attack_summary": sorted(mitre_map.values(), key=lambda x: (-x["count"], x["technique_id"])),
        "cvss_summary": {
            "version": "3.1",
            "max_score": max_cvss,
            "average_score": avg_cvss,
            "overall_rating": cvss_severity_rating(max_cvss),
            "distribution": {
                "critical": sum(1 for s in cvss_scores if s >= 9.0),
                "high": sum(1 for s in cvss_scores if 7.0 <= s < 9.0),
                "medium": sum(1 for s in cvss_scores if 4.0 <= s < 7.0),
                "low": sum(1 for s in cvss_scores if 0.1 <= s < 4.0),
                "none": sum(1 for s in cvss_scores if s <= 0.0),
            },
        },
        "cve_summary": sorted(cve_map.values(), key=lambda x: x["cve"], reverse=True),
    }
