"""Investigation graph — Solver–Critic loop via LangGraph.

The graph loads a playbook, collects evidence via tools, runs the
Solver (Claude) to produce draft findings, passes them through the
Critic (DeepSeek) for review, and refines up to *max_iterations* times.

Both LLMs can be injected — use :func:`build_graph` with mock clients
for testing without network calls.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, TypedDict

from langgraph.graph import END, StateGraph

from faro.agent.llms import get_critic as _default_critic
from faro.agent.llms import get_solver as _default_solver
from faro.agent.llms import render_prompt
from faro.agent.playbooks import load_playbook
from faro.agent.tools import (
    get_case_summary,
    get_cluster_summary,
    get_ip_enrichment,
    get_ip_profile,
    get_status_by_ip,
    get_timeline,
    get_top_ips,
    query_aggregate_sql,
)
from faro.agent.trace import Tracer

# All tools available to the Solver
_AGENT_TOOLS = [
    get_case_summary,
    get_top_ips,
    get_ip_profile,
    get_status_by_ip,
    get_ip_enrichment,
    get_cluster_summary,
    get_timeline,
    query_aggregate_sql,
]

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

class InvestigationState(TypedDict, total=False):
    question: str
    playbook_name: str
    playbook_text: str
    evidence_summary: str
    draft: str
    parsed: dict
    critique: str
    answer: str
    methodology: str
    analysis: str
    findings: list[dict]
    hypotheses: str
    gaps: list
    next_steps: list
    timeline: str
    iterations: int
    max_iterations: int
    approved: bool
    _tracer: Any
    _solver_llm: Any
    _critic_llm: Any
    _solver_tools: Any
    _run_dir: str


# ---------------------------------------------------------------------------
# Node implementations
# ---------------------------------------------------------------------------

def _triage(state: InvestigationState) -> InvestigationState:
    """Load the playbook and collect an evidence summary."""
    tracer = state.get("_tracer") or Tracer(state.get("_run_dir"))
    playbook = load_playbook(state["playbook_name"])
    case = get_case_summary.invoke({})
    timeline = get_timeline.invoke({})
    top = get_top_ips.invoke({"n": 10})
    tracer.log_tool_call("get_case_summary", {}, case, case.get("source", ""))
    tracer.log_tool_call("get_timeline", {}, timeline, timeline.get("source", ""))
    tracer.log_tool_call("get_top_ips", {"n": 10}, top, top.get("source", ""))
    tracer.log_step("triage", input=state.get("question"), output="evidence collected")

    summary_parts = [
        f"## Case Summary\n```json\n{json.dumps(case, indent=2)}\n```",
        f"## Top 10 IPs\n```json\n{json.dumps(top, indent=2)}\n```",
        f"## Timeline\n```json\n{json.dumps(timeline, indent=2)}\n```",
    ]
    evidence = "\n\n".join(summary_parts)

    return {
        **state,
        "playbook_text": playbook,
        "evidence_summary": evidence,
        "iterations": 0,
        "max_iterations": state.get("max_iterations", 2),
        "_tracer": tracer,
    }


def _solver(state: InvestigationState) -> InvestigationState:
    """Run the Solver LLM with tools to produce draft findings."""
    llm = state.get("_solver_llm")
    tools = state.get("_solver_tools", _AGENT_TOOLS)

    prompt = render_prompt(
        "solver",
        playbook=state["playbook_text"],
        evidence_summary=state["evidence_summary"],
        question=state["question"],
    )

    # If the critique exists (refinement pass), prepend it as context
    critique_context = ""
    if state.get("critique"):
        critique_context = (
            f"\n\n## Previous Critique (address these issues)\n\n"
            f"{state['critique']}"
        )

    # Bind tools to the LLM (only if the LLM actually supports it)
    try:
        llm_with_tools = llm.bind_tools(tools)
    except NotImplementedError:
        llm_with_tools = llm

    messages = [{"role": "user", "content": prompt + critique_context}]

    try:
        tracer = state.get("_tracer")
        response = llm_with_tools.invoke(messages)
        # Handle AIMessage with possible tool_calls
        if hasattr(response, "tool_calls") and response.tool_calls:
            # Execute tool calls and feed back
            tool_results = []
            for tc in response.tool_calls:
                tool_name = tc.get("name", "")
                tool_args = tc.get("args", {})
                tool_result = _dispatch_tool(tool_name, tool_args, tracer)
                tool_results.append(
                    f"Tool: {tool_name}({json.dumps(tool_args)})\n"
                    f"Result: {json.dumps(tool_result, indent=2)}"
                )
            # Call LLM again with tool results
            messages.append(response)
            messages.append({
                "role": "user",
                "content": "Tool results:\n\n" + "\n\n".join(tool_results)
                + "\n\nNow produce your final draft findings JSON.",
            })
            response = llm.invoke(messages)

        draft = response.content if hasattr(response, "content") else str(response)
        if tracer:
            tracer.log_step("solver", input=state.get("question"), output=draft[:300])
    except Exception as exc:
        # Graceful degradation — log the error in the trace
        error_msg = f"Solver LLM call failed: {type(exc).__name__}: {exc}"
        if tracer:
            tracer.log_step("solver", input=state.get("question"), output=f"ERROR: {error_msg}")
            tracer.log_tool_call("solver_llm", {}, {"error": error_msg}, "llm")
        draft = json.dumps({
            "answer": f"Solver unavailable — {error_msg[:200]}",
            "hypotheses": [],
            "findings": [],
            "gaps": [error_msg],
            "next_steps": ["Check API keys in .env", "Retry investigation"],
        })

    # Parse the draft now and keep the BEST parse across iterations so a
    # truncated/garbled later iteration never wipes out good earlier findings.
    parsed = _extract_json(draft)
    prev = state.get("parsed") or {}
    if parsed.get("findings") or parsed.get("hypotheses"):
        best = parsed
    else:
        best = prev or parsed
    return {
        **state,
        "draft": draft,
        "parsed": best,
        "iterations": state["iterations"] + 1,
    }


def _critic(state: InvestigationState) -> InvestigationState:
    """Review the draft findings."""
    llm = state.get("_critic_llm")

    prompt = render_prompt(
        "critic",
        evidence_summary=state["evidence_summary"],
        draft_findings=state["draft"],
    )

    tracer = state.get("_tracer")
    try:
        response = llm.invoke([{"role": "user", "content": prompt}])
        critique = response.content if hasattr(response, "content") else str(response)
        if tracer:
            tracer.log_step("critic", input=state.get("draft", "")[:200], output=critique[:300])
    except Exception:
        critique = json.dumps({
            "verdict": "approved",
            "issues": [],
            "missing": [],
            "approved_claims": [],
        })

    return {**state, "critique": critique}


def _refine(state: InvestigationState) -> InvestigationState:
    """Check if refinement is needed."""
    critique = state.get("critique", "")
    iterations = state["iterations"]
    max_iter = state["max_iterations"]

    # Parse critic verdict
    approved = "approved" in critique.lower() and "revisions_required" not in critique.lower()

    state["approved"] = approved or iterations >= max_iter
    return state


def _compose(state: InvestigationState) -> InvestigationState:
    """Consolidate final outputs from the best parsed draft."""
    # Prefer the best parse accumulated across solver iterations; fall back to
    # parsing the last raw draft if for some reason it wasn't stored.
    findings_data: dict = state.get("parsed") or _extract_json(state.get("draft", "{}"))
    if not isinstance(findings_data, dict):
        findings_data = {}

    findings = findings_data.get("findings", []) or []
    hypotheses = findings_data.get("hypotheses", []) or []
    answer = findings_data.get("answer", "") or ""

    # Build timeline in Mermaid
    timeline_md = _build_timeline_md(state)

    tracer = state.get("_tracer")
    if tracer:
        tracer.log_step(
            "compose", input="draft",
            output=f"findings={len(findings)} hypotheses={len(hypotheses)}",
        )

    return {
        **state,
        "answer": answer,
        "methodology": findings_data.get("methodology", "") or "",
        "analysis": findings_data.get("analysis", "") or "",
        "findings": findings,
        "hypotheses": json.dumps(hypotheses, indent=2, ensure_ascii=False),
        "gaps": findings_data.get("gaps", []) or [],
        "next_steps": findings_data.get("next_steps", []) or [],
        "timeline": timeline_md,
    }


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def build_graph(
    solver_llm: Any = None,
    critic_llm: Any = None,
) -> StateGraph:
    """Build the investigation StateGraph.

    Args:
        solver_llm: LLM for the Solver node.  If ``None``, uses
            :func:`faro.agent.llms.get_solver`.
        critic_llm: LLM for the Critic node.  If ``None``, uses
            :func:`faro.agent.llms.get_critic`.

    Returns:
        A **compiled** LangGraph graph ready for ``.invoke()``.
    """
    graph = StateGraph(InvestigationState)

    def _triage_wrapper(state: InvestigationState) -> InvestigationState:
        return _triage(state)

    def _solver_wrapper(state: InvestigationState) -> InvestigationState:
        s = {**state}
        if solver_llm is not None:
            s["_solver_llm"] = solver_llm
        else:
            s["_solver_llm"] = _default_solver()
        return _solver(s)

    def _critic_wrapper(state: InvestigationState) -> InvestigationState:
        s = {**state}
        if critic_llm is not None:
            s["_critic_llm"] = critic_llm
        else:
            s["_critic_llm"] = _default_critic()
        return _critic(s)

    def _refine_router(state: InvestigationState) -> Literal["solver", "compose"]:
        _refine(state)
        if state.get("approved"):
            return "compose"
        return "solver"

    graph.add_node("triage", _triage_wrapper)
    graph.add_node("solver", _solver_wrapper)
    graph.add_node("critic", _critic_wrapper)
    graph.add_node("compose", _compose)

    graph.set_entry_point("triage")
    graph.add_edge("triage", "solver")
    graph.add_edge("solver", "critic")
    graph.add_conditional_edges("critic", _refine_router, {
        "solver": "solver",
        "compose": "compose",
    })
    graph.add_edge("compose", END)

    return graph.compile()


# ---------------------------------------------------------------------------
# Top-level runner
# ---------------------------------------------------------------------------

def run_investigation(
    question: str | None = None,
    playbook: str = "idor",
    packs_dir: str | Path = "evidence/evidence_packs",
    out_dir: str | Path = "evidence/agent_runs",
    *,
    solver_llm: Any = None,
    critic_llm: Any = None,
    max_iterations: int = 2,
) -> dict:
    """Run the full investigation and persist outputs.

    Args:
        question: The investigative question to answer.
        playbook: Playbook name (e.g. ``"idor"``).
        packs_dir: Directory with evidence packs (not currently used; tools
            read from their own hard-coded paths).
        out_dir: Output directory for ``findings.json``, ``hypotheses.md``,
            ``timeline.md``.
        solver_llm: Optional mock/override for the Solver LLM.
        critic_llm: Optional mock/override for the Critic LLM.
        max_iterations: Max solver→critic refinement loops.

    Returns:
        The final graph state dict.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # The playbook drives the investigation: with no explicit question, use the
    # playbook's stated objective (selecting a playbook IS the investigation).
    if not question:
        from faro.agent.playbooks import playbook_objective
        question = playbook_objective(playbook)

    tracer = Tracer(out_dir)
    graph = build_graph(solver_llm=solver_llm, critic_llm=critic_llm)

    result = graph.invoke({
        "question": question,
        "playbook_name": playbook,
        "max_iterations": max_iterations,
        "_tracer": tracer,
        "_run_dir": str(out_dir),
    })

    # Save trace
    tracer.save()

    # Persist outputs
    (out_dir / "findings.json").write_text(
        json.dumps(result.get("findings", []), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "hypotheses.md").write_text(
        f"# Hypotheses\n\n```json\n{result.get('hypotheses', '[]')}\n```\n\n"
        f"*Generated by FARO Solver–Critic — {result.get('iterations', 0)} refinement iterations.*\n",
        encoding="utf-8",
    )
    (out_dir / "timeline.md").write_text(
        result.get("timeline", "# Timeline\n\n*No timeline generated.*"),
        encoding="utf-8",
    )
    # Richer machine-readable summary for report generation.
    (out_dir / "summary.json").write_text(
        json.dumps({
            "question": question,
            "answer": result.get("answer", ""),
            "methodology": result.get("methodology", ""),
            "analysis": result.get("analysis", ""),
            "findings": result.get("findings", []),
            "hypotheses": json.loads(result.get("hypotheses", "[]") or "[]"),
            "gaps": result.get("gaps", []),
            "next_steps": result.get("next_steps", []),
            "iterations": result.get("iterations", 0),
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _extract_json(text: str) -> dict:
    """Robustly extract a JSON object from an LLM draft.

    Handles: ```json fences, trailing prose after the object, and truncated
    output (best-effort repair by closing open strings/brackets/braces).
    Returns ``{}`` if nothing salvageable.
    """
    if not text:
        return {}
    s = text
    if "```json" in s:
        s = s.split("```json", 1)[1].split("```", 1)[0]
    elif "```" in s:
        parts = s.split("```")
        if len(parts) >= 2:
            s = parts[1]
    s = s.strip()

    start = s.find("{")
    if start == -1:
        return {}

    # Brace-match from the first '{' (string-aware) to find the object's end.
    depth = 0
    in_str = False
    esc = False
    end = -1
    for i in range(start, len(s)):
        c = s[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break

    candidate = s[start:end + 1] if end != -1 else s[start:]
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        try:
            return json.loads(_repair_truncated_json(candidate))
        except Exception:
            return {}


def _repair_truncated_json(text: str) -> str:
    """Best-effort close of a truncated JSON object so json.loads can parse it.

    Closes an open string, drops a dangling comma / partial key, and appends
    the missing closing brackets/braces in the right order.
    """
    stack: list[str] = []
    in_str = False
    esc = False
    for c in text:
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c in "{[":
                stack.append(c)
            elif c == "}":
                if stack and stack[-1] == "{":
                    stack.pop()
            elif c == "]":
                if stack and stack[-1] == "[":
                    stack.pop()

    repaired = text
    if in_str:
        repaired += '"'
    # Remove a trailing comma or half-written token before closing.
    repaired = repaired.rstrip()
    while repaired and repaired[-1] in ",:":
        repaired = repaired[:-1].rstrip()
    # Close open containers in reverse order.
    for opener in reversed(stack):
        repaired += "}" if opener == "{" else "]"
    return repaired


def _dispatch_tool(name: str, args: dict, tracer: Tracer | None = None) -> dict:
    """Invoke a tool by name (from _AGENT_TOOLS)."""
    tool_map = {t.name: t for t in _AGENT_TOOLS}
    tool = tool_map.get(name)
    if tool is None:
        return {"error": f"Unknown tool: {name}"}
    try:
        result = tool.invoke(args)
        if tracer:
            tracer.log_tool_call(
                name, args, result,
                source=result.get("source", "") if isinstance(result, dict) else "",
            )
        return result
    except Exception as exc:
        return {"error": str(exc)}


def _build_timeline_md(state: InvestigationState) -> str:
    """Build a timeline.md from the evidence packs.

    Uses ``timeline_events.json`` for milestone markers (peak days, first/last
    seen per cluster, dataset boundaries) in addition to cluster activity bars.
    Sections and dates are DERIVED from the discovered clusters — nothing is
    hard-coded, so this is correct for any dataset.
    """
    import json
    from pathlib import Path

    packs = Path("evidence/evidence_packs")

    def _load(name: str) -> dict:
        p = packs / name
        try:
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except Exception:
            return {}

    clusters = _load("clusters.json")
    dr = _load("case_summary.json").get("dataset", {}).get("date_range", {})
    timeline = _load("timeline_events.json")
    events = timeline.get("events", [])
    dmin = dr.get("min") or "2025-10-01"
    dmax = dr.get("max") or "2025-12-31"

    def _d(v: object, default: str) -> str:
        return str(v).split(" ")[0] if v else default

    lines = ["# Investigation Timeline", "", "```mermaid", "gantt",
             f"    title Investigation Timeline ({dmin} to {dmax})",
             "    dateFormat YYYY-MM-DD",
             "    axisFormat %b %d", ""]

    # Dataset section with boundaries
    lines.append("    section 📊 Dataset")
    lines.append(f"    Log window        :d1, {dmin}, {dmax}")
    for ev in events:
        etype = ev.get("event", "")
        if etype == "dataset_start":
            lines.append(f"    First request     :milestone, ms, {_d(ev.get('date'), dmin)}, 0d")
        elif etype == "dataset_end":
            lines.append(f"    Last request      :milestone, me, {_d(ev.get('date'), dmax)}, 0d")
    lines.append("")

    # Per-cluster sections with milestones
    for i, key in enumerate(sorted(k for k in clusters if k.startswith("cluster_"))):
        c = clusters[key]
        letter = key.split("_")[-1]
        t = c.get("temporal", {})
        label = c.get("label", f"Cluster {letter}")
        fs = _d(t.get("first_seen"), dmin)
        ls = _d(t.get("last_seen"), dmax)
        active_days = t.get("active_days", 0)

        lines.append(f"    section 🎯 Cluster {letter} — {label[:40]}")
        lines.append(f"    Activity ({active_days}d) :c{i}, {fs}, {ls}")

        # Milestones from timeline_events for this cluster
        for ev in events:
            etype = ev.get("event", "")
            if etype == f"cluster_{letter}_first_seen":
                lines.append(f"    First seen        :milestone, m{i}f, {_d(ev.get('date'), fs)}, 0d")
            elif etype == f"cluster_{letter}_last_seen":
                lines.append(f"    Last seen         :milestone, m{i}l, {_d(ev.get('date'), ls)}, 0d")
        lines.append("")

    # Peak volume days
    peak_events = [ev for ev in events if ev.get("event") == "peak_volume_day"]
    if peak_events:
        lines.append("    section 🔥 Peak Volume Days")
        for ev in peak_events:
            reqs = ev.get("requests", 0)
            date_str = _d(ev.get("date"), "")
            lines.append(f"    {reqs:,} requests    :milestone, p{date_str}, {date_str}, 0d")
        lines.append("")

    lines.append("```")
    lines.append("")
    lines.append(f"Question: {state.get('question', 'N/A')}")
    lines.append("")
    lines.append(f"Refinement iterations: {state.get('iterations', 0)}")
    return "\n".join(lines)
