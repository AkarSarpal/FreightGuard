"""LangGraph state machine — 5-node FreightGuard investigation agent."""
from langgraph.graph import StateGraph, END

from .state import InvestigationState
from .nodes.classifier import classifier_node
from .nodes.investigator import investigator_node
from .nodes.pivoteer import pivoteer_node
from .nodes.impact_assessor import impact_assessor_node
from .nodes.verdicteer import verdicteer_node


def _route_after_pivoteer(state: InvestigationState) -> str:
    """If evidence is inconclusive, go straight to verdicteer (no point estimating impact)."""
    if state.get("evidence_quality") == "inconclusive":
        return "verdicteer"
    return "impact_assessor"


def build_graph() -> StateGraph:
    graph = StateGraph(InvestigationState)

    graph.add_node("classifier", classifier_node)
    graph.add_node("investigator", investigator_node)
    graph.add_node("pivoteer", pivoteer_node)
    graph.add_node("impact_assessor", impact_assessor_node)
    graph.add_node("verdicteer", verdicteer_node)

    graph.set_entry_point("classifier")
    graph.add_edge("classifier", "investigator")
    graph.add_edge("investigator", "pivoteer")
    graph.add_conditional_edges(
        "pivoteer",
        _route_after_pivoteer,
        {"impact_assessor": "impact_assessor", "verdicteer": "verdicteer"},
    )
    graph.add_edge("impact_assessor", "verdicteer")
    graph.add_edge("verdicteer", END)

    return graph.compile()


# Compiled graph — import and call .ainvoke() or .astream()
investigation_graph = build_graph()
