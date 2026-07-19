from langchain_groq import ChatGroq
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from core.state import SecurityState
import os
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(

        model_name="llama-3.3-70b-versatile",

    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0
)

# ── Node 1: Vulnerability Scanner ────────────────────────────
def vulnerability_scanner(state: SecurityState) -> SecurityState:
    prompt = ChatPromptTemplate.from_messages([
        ("system", """You are an expert security researcher 
         and penetration tester. Analyze code for security
         vulnerabilities with extreme precision."""),
        ("human", """Scan this {language} code for ALL 
security vulnerabilities.

Check for:
🔴 CRITICAL:
- SQL Injection
- Command Injection  
- Hardcoded passwords/API keys/tokens
- Remote Code Execution
- Path Traversal

🟠 HIGH:
- XSS (Cross-Site Scripting)
- Insecure Deserialization
- XML External Entity (XXE)
- Buffer Overflow
- Race Conditions

🟡 MEDIUM:
- Insecure Direct Object Reference
- Missing Authentication
- Broken Access Control
- Sensitive Data Exposure

🟢 LOW:
- Missing input validation
- Weak error handling
- Insecure logging

For EACH vulnerability found format as:
SEVERITY: [CRITICAL/HIGH/MEDIUM/LOW]
TYPE: [vulnerability name]
LINE: [approximate line or area]
DESCRIPTION: [what the issue is]
EXPLOIT: [how an attacker could use this]
---

Code to analyze:
{code}""")
    ])
    
    chain = prompt | llm | StrOutputParser()
    result = chain.invoke({
        "language": state["language"],
        "code": state["code"][:4000]
    })
    
    # Parse vulnerabilities
    vulns = []
    current = {}
    for line in result.split("\n"):
        line = line.strip()
        if line.startswith("SEVERITY:"):
            if current:
                vulns.append(current)
            current = {"severity": line.replace("SEVERITY:", "").strip()}
        elif line.startswith("TYPE:"):
            current["type"] = line.replace("TYPE:", "").strip()
        elif line.startswith("DESCRIPTION:"):
            current["description"] = line.replace("DESCRIPTION:", "").strip()
        elif line.startswith("EXPLOIT:"):
            current["exploit"] = line.replace("EXPLOIT:", "").strip()
        elif line == "---" and current:
            vulns.append(current)
            current = {}
    
    if current:
        vulns.append(current)
    
    # Count severities
    severity_counts = {
        "CRITICAL": 0, "HIGH": 0,
        "MEDIUM": 0, "LOW": 0
    }
    for v in vulns:
        sev = v.get("severity", "").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
    
    needs_deep = (
        severity_counts["CRITICAL"] > 0 or
        severity_counts["HIGH"] > 2
    )
    
    return {
        "vulnerabilities": vulns if vulns else [{"severity": "NONE", "type": "No vulnerabilities found", "description": result}],
        "severity_counts": severity_counts,
        "needs_deep_scan": needs_deep
    }


# ── Node 2: OWASP Checker ────────────────────────────────────
def owasp_checker(state: SecurityState) -> SecurityState:
    prompt = ChatPromptTemplate.from_messages([
        ("system", "You are an OWASP security expert."),
        ("human", """Check this code against OWASP Top 10 2023.

OWASP Top 10:
A01 - Broken Access Control
A02 - Cryptographic Failures
A03 - Injection
A04 - Insecure Design
A05 - Security Misconfiguration
A06 - Vulnerable Components
A07 - Auth Failures
A08 - Data Integrity Failures
A09 - Logging Failures
A10 - SSRF

For each OWASP category violated, format as:
OWASP: [A0X - Category Name]
STATUS: [VIOLATED/PASS]
DETAIL: [specific issue found]
---

Code:
{code}""")
    ])
    
    chain = prompt | llm | StrOutputParser()
    result = chain.invoke({"code": state["code"][:3000]})
    
    owasp_issues = []
    current = {}
    for line in result.split("\n"):
        line = line.strip()
        if line.startswith("OWASP:"):
            if current:
                owasp_issues.append(current)
            current = {"category": line.replace("OWASP:", "").strip()}
        elif line.startswith("STATUS:"):
            current["status"] = line.replace("STATUS:", "").strip()
        elif line.startswith("DETAIL:"):
            current["detail"] = line.replace("DETAIL:", "").strip()
        elif line == "---" and current:
            owasp_issues.append(current)
            current = {}
    
    if current:
        owasp_issues.append(current)
    
    return {"owasp_issues": owasp_issues if owasp_issues
            else [{"category": "Analysis", "status": "PASS",
                   "detail": result}]}


# ── Node 3: Code Quality Analyzer ───────────────────────────
def quality_analyzer(state: SecurityState) -> SecurityState:
    prompt = ChatPromptTemplate.from_messages([
        ("system", "You are a senior code reviewer."),
        ("human", """Analyze code quality and security practices.

Check:
- Input validation missing
- Error handling (sensitive info in errors?)
- Logging (passwords logged?)
- Dependencies (outdated/vulnerable imports?)
- Secrets management
- Code complexity issues
- Dead code / commented credentials

List each issue as a bullet point starting with ❌

Code:
{code}""")
    ])
    
    chain = prompt | llm | StrOutputParser()
    result = chain.invoke({"code": state["code"][:3000]})
    
    issues = [l.strip() for l in result.split("\n")
              if l.strip().startswith("❌")]
    
    return {"quality_issues": issues if issues
            else [result]}


# ── Node 4: Security Scorer ──────────────────────────────────
def calculate_security_score(state: SecurityState) -> SecurityState:
    counts = state["severity_counts"]
    
    score = 100
    score -= counts.get("CRITICAL", 0) * 25
    score -= counts.get("HIGH", 0) * 15
    score -= counts.get("MEDIUM", 0) * 7
    score -= counts.get("LOW", 0) * 3
    score -= len(state["owasp_issues"]) * 2
    
    score = max(0, min(100, score))
    return {"security_score": score}


# ── Node 5: Deep Fix (Critical Issues) ──────────────────────
def deep_fix_agent(state: SecurityState) -> SecurityState:
    prompt = ChatPromptTemplate.from_messages([
        ("system", """You are a senior security engineer.
         Fix ALL security vulnerabilities in the code.
         Add security comments explaining each fix."""),
        ("human", """CRITICAL SECURITY ISSUES FOUND.
Fix ALL vulnerabilities in this code.

Vulnerabilities to fix:
{vulns}

Rules:
1. Fix every vulnerability
2. Add # SECURITY FIX: comment for each change
3. Keep original functionality
4. Use security best practices
5. Return COMPLETE fixed code only

Original code:
{code}""")
    ])
    
    chain = prompt | llm | StrOutputParser()
    
    vuln_summary = "\n".join([
        f"- {v.get('severity','')}: {v.get('type','')}"
        for v in state["vulnerabilities"][:5]
    ])
    
    result = chain.invoke({
        "vulns": vuln_summary,
        "code": state["code"][:3000]
    })
    
    return {"fixed_code": result}


# ── Node 6: Standard Fix (Low/Medium) ───────────────────────
def standard_fix_agent(state: SecurityState) -> SecurityState:
    prompt = ChatPromptTemplate.from_messages([
        ("system", "You are a security-conscious developer."),
        ("human", """Improve this code's security.

Add:
- Input validation
- Better error handling  
- Security best practices
- Comments for improvements

Add # IMPROVEMENT: comments.
Return complete improved code.

Code:
{code}""")
    ])
    
    chain = prompt | llm | StrOutputParser()
    result = chain.invoke({"code": state["code"][:3000]})
    return {"fixed_code": result}


# ── Node 7: Final Report ─────────────────────────────────────
def generate_report(state: SecurityState) -> SecurityState:
    score = state["security_score"]
    counts = state["severity_counts"]
    
    if score >= 80:
        verdict = "✅ SECURE"
        recommendation = "Code is relatively secure. Minor improvements suggested."
    elif score >= 60:
        verdict = "🟡 NEEDS IMPROVEMENT"
        recommendation = "Fix medium and high vulnerabilities before deployment."
    elif score >= 40:
        verdict = "🟠 HIGH RISK"
        recommendation = "Do NOT deploy. Fix all HIGH and CRITICAL issues first."
    else:
        verdict = "🔴 CRITICAL RISK"
        recommendation = "IMMEDIATELY fix all vulnerabilities. Code is dangerous."
    
    report = f"""
# Security Audit Report

## Overall Verdict: {verdict}
## Security Score: {score}/100

## Vulnerability Summary
- 🔴 Critical: {counts.get('CRITICAL', 0)}
- 🟠 High: {counts.get('HIGH', 0)}
- 🟡 Medium: {counts.get('MEDIUM', 0)}
- 🟢 Low: {counts.get('LOW', 0)}

## Recommendation
{recommendation}

## OWASP Compliance
{len([o for o in state['owasp_issues'] if o.get('status') == 'VIOLATED'])} 
OWASP Top 10 categories violated.

## Next Steps
1. Apply the auto-generated security fixes
2. Add proper input validation throughout
3. Use environment variables for all secrets
4. Implement proper error handling
5. Add security testing to CI/CD pipeline
"""
    return {"final_report": report}


# ── Router: Deep or Standard Fix? ───────────────────────────
def route_fix(state: SecurityState) -> str:
    if state.get("needs_deep_scan", False):
        return "deep_fix"
    return "standard_fix"