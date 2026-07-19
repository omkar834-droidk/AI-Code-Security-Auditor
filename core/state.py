from typing import TypedDict, List

class SecurityState(TypedDict):
    code: str
    language: str
    vulnerabilities: List[dict]
    owasp_issues: List[dict]
    quality_issues: List[str]
    fixed_code: str
    security_score: int
    severity_counts: dict
    final_report: str
    needs_deep_scan: bool