"""Loads and validates a system description. Only the fields the rules use are required."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List

VALID_TYPES = {"external_actor", "web_app", "api", "database", "queue", "storage", "service"}
VALID_CLASS = {"public", "internal", "confidential", "restricted"}


class ModelError(Exception):
    pass


@dataclass
class Component:
    id: str
    name: str
    type: str
    exposure: str            # "internet" | "internal"
    auth: str                # "none" | "password" | "mfa" | "token" | "mtls" | "n/a"
    data: str                # highest data classification it handles
    logs_pii: bool = False
    encrypted_at_rest: bool = True


@dataclass
class Flow:
    id: str
    source: str
    target: str
    protocol: str            # "https" | "http" | "tcp" | "internal"
    data: str
    crosses_trust_boundary: bool = True
    notes: str = ""


@dataclass
class SystemModel:
    name: str
    description: str
    components: Dict[str, Component] = field(default_factory=dict)
    flows: List[Flow] = field(default_factory=list)


def _need(obj: dict, key: str, ctx: str):
    if key not in obj or obj[key] in (None, ""):
        raise ModelError(f"{ctx}: missing required field '{key}'")
    return obj[key]


def load_model(path: str) -> SystemModel:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ModelError(f"Cannot read model {path}: {exc}") from exc

    model = SystemModel(name=_need(raw, "name", "model"),
                        description=raw.get("description", ""))
    for c in _need(raw, "components", "model"):
        cid = _need(c, "id", "component")
        if cid in model.components:
            raise ModelError(f"duplicate component id '{cid}'")
        ctype = _need(c, "type", f"component {cid}")
        if ctype not in VALID_TYPES:
            raise ModelError(f"component {cid}: type must be one of {sorted(VALID_TYPES)}")
        data = _need(c, "data", f"component {cid}")
        if data not in VALID_CLASS:
            raise ModelError(f"component {cid}: data must be one of {sorted(VALID_CLASS)}")
        model.components[cid] = Component(
            id=cid, name=c.get("name", cid), type=ctype,
            exposure=c.get("exposure", "internal"), auth=c.get("auth", "n/a"), data=data,
            logs_pii=bool(c.get("logs_pii", False)),
            encrypted_at_rest=bool(c.get("encrypted_at_rest", True)))

    for f in raw.get("flows", []):
        fid = _need(f, "id", "flow")
        for end in ("source", "target"):
            if _need(f, end, f"flow {fid}") not in model.components:
                raise ModelError(f"flow {fid}: unknown {end} '{f[end]}'")
        model.flows.append(Flow(
            id=fid, source=f["source"], target=f["target"],
            protocol=_need(f, "protocol", f"flow {fid}"), data=f.get("data", ""),
            crosses_trust_boundary=bool(f.get("crosses_trust_boundary", True)),
            notes=f.get("notes", "")))
    return model
