"""Markdown report and Mermaid data-flow diagram (Mermaid renders natively on GitHub)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import List

from .model import SystemModel
from .rules import Threat, SEVERITY_ORDER


def _mermaid_id(s: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in s)


def diagram(m: SystemModel) -> str:
    lines = ["flowchart LR"]
    for c in m.components.values():
        shape = f'(["{c.name} [{c.data}]"])' if c.type == "external_actor" else f'["{c.name} [{c.data}]"]'
        lines.append(f"    {_mermaid_id(c.id)}{shape}")
    for f in m.flows:
        arrow = f"-. {f.protocol} .->" if f.protocol == "http" else f"-->|{f.protocol}|"
        lines.append(f"    {_mermaid_id(f.source)} {arrow} {_mermaid_id(f.target)}")
    return "\n".join(lines)


def markdown(m: SystemModel, threats: List[Threat]) -> str:
    counts = Counter(t.severity for t in threats)
    out = [f"# Threat model: {m.name}", "",
           f"_Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by Threat Model "
           "Generator (STRIDE, rule-based). Review every threat with the system owner._", ""]
    if m.description:
        out += [m.description, ""]
    out += ["## Summary", "",
            f"Components: {len(m.components)} · Data flows: {len(m.flows)} · Threats: {len(threats)}", "",
            "| Critical | High | Medium | Low |", "|---|---|---|---|",
            f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} |", "",
            "## Data-flow diagram", "", "```mermaid", diagram(m), "```", "",
            "## Threats", ""]
    if not threats:
        out.append("No threats matched the current rules. This does not mean the system is secure.")
    else:
        out += ["| Severity | STRIDE | Element | Threat | Mitigation | ASVS |", "|---|---|---|---|---|---|"]
        for t in threats:
            out.append(f"| {t.severity} | {t.category} ({t.label()}) | {t.element} | {t.title} | "
                       f"{t.mitigation} | {t.asvs} |")
    out += ["", "## Limits of this model", "",
            "- Rules are pattern-based on the description you wrote. A threat you don't describe can't be found.",
            "- STRIDE is a checklist for thinking, not proof of coverage.",
            "- Use the output to start a design review with the team, then update the model as the system changes.", ""]
    return "\n".join(out)
