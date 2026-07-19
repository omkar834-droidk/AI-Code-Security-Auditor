from langgraph.graph import StateGraph, END
from core.state import SecurityState
from core.nodes import (
    vulnerability_scanner,
    owasp_checker,
    quality_analyzer,
    calculate_security_score,
    deep_fix_agent,
    standard_fix_agent,
    generate_report,
    route_fix
)

def build_security_graph():
    graph = StateGraph(SecurityState)

    # Nodes
    graph.add_node("vuln_scan",    vulnerability_scanner)
    graph.add_node("owasp_check",  owasp_checker)
    graph.add_node("quality",      quality_analyzer)
    graph.add_node("scorer",       calculate_security_score)
    graph.add_node("deep_fix",     deep_fix_agent)
    graph.add_node("standard_fix", standard_fix_agent)
    graph.add_node("report",       generate_report)

    # Entry
    graph.set_entry_point("vuln_scan")

    # Flow
    graph.add_edge("vuln_scan",   "owasp_check")
    graph.add_edge("owasp_check", "quality")
    graph.add_edge("quality",     "scorer")

    # Conditional — Critical issues? Deep fix!
    graph.add_conditional_edges(
        "scorer",
        route_fix,
        {
            "deep_fix":     "deep_fix",
            "standard_fix": "standard_fix"
        }
    )

    graph.add_edge("deep_fix",     "report")
    graph.add_edge("standard_fix", "report")
    graph.add_edge("report",       END)

    return graph.compile()