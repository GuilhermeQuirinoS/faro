# FARO Agent Graph — Solver-Critic Loop

```mermaid
graph TD
    START([Start]) --> TRIAGE

    subgraph "State"
        Q[question]
        PB[playbook_text]
        EV[evidence_summary]
        DR[draft]
        CR[critique]
        IT[iterations]
    end

    TRIAGE[Triage Node<br/>Load playbook from playbooks/*.md<br/>Collect evidence via tools<br/>3 tool calls: case_summary, timeline, top_ips] --> SOLVER

    SOLVER[Solver Node<br/>Claude with 8 tools<br/>ReAct loop: question + playbook + evidence<br/>Produces draft findings JSON<br/>Cites source artefacts] --> CRITIC

    CRITIC[Critic Node<br/>DeepSeek reviewer<br/>Checks: evidence anchors,<br/>numerical accuracy, logic,<br/>completeness, gaps] --> REFINE

    REFINE{Refine?}

    REFINE -->|Revisions required<br/>AND iterations < MAX| SOLVER
    REFINE -->|Approved<br/>OR iterations >= MAX| COMPOSE

    COMPOSE[Compose Node<br/>Extract findings.json<br/>Generate hypotheses.md<br/>Generate timeline.md with Mermaid gantt] --> ENDN([End])

    style TRIAGE fill:#e1f5fe
    style SOLVER fill:#c8e6c9
    style CRITIC fill:#fff9c4
    style REFINE fill:#ffe0b2
    style COMPOSE fill:#d1c4e9
```
