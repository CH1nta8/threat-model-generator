"""STRIDE rules. Each rule is a plain function that returns threats for one element or flow.

Threat = (STRIDE category, element, description, mitigation, OWASP ASVS reference).
Add a rule by writing one more function and listing it in ELEMENT_RULES or FLOW_RULES.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List

from .model import Component, Flow, SystemModel

STRIDE = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation",
          "I": "Information disclosure", "D": "Denial of service", "E": "Elevation of privilege"}


@dataclass
class Threat:
    category: str       # S, T, R, I, D, E
    element: str        # component or flow id
    title: str
    severity: str       # low | medium | high | critical
    mitigation: str
    asvs: str

    def label(self) -> str:
        return f"{STRIDE[self.category]}"


def _internet_exposed(c: Component) -> bool:
    return c.exposure == "internet"


# ---------------- element rules
def r_spoof_no_auth(m: SystemModel, c: Component) -> List[Threat]:
    if c.type in ("external_actor",) or c.auth != "none" or c.type == "queue":
        return []
    sev = "critical" if _internet_exposed(c) and c.data in ("confidential", "restricted") else "high"
    return [Threat("S", c.id, f"{c.name} accepts requests without authentication", sev,
                   "Require authentication for every non-public operation; use MFA for admin paths.",
                   "V2.1 / V4.1")]


def r_spoof_weak_auth(m: SystemModel, c: Component) -> List[Threat]:
    if c.auth == "password" and c.data in ("confidential", "restricted"):
        return [Threat("S", c.id, f"{c.name} relies on password-only login for sensitive data",
                       "high", "Add MFA and account lockout; store passwords with Argon2id or bcrypt.",
                       "V2.1.1 / V2.2.1")]
    return []


def r_tamper_storage(m: SystemModel, c: Component) -> List[Threat]:
    if c.type in ("database", "storage") and not c.encrypted_at_rest and c.data != "public":
        return [Threat("T", c.id, f"{c.name} stores {c.data} data without encryption at rest",
                       "high", "Enable encryption at rest with managed keys and restrict write access.",
                       "V6.2 / V6.4")]
    return []


def r_info_pii_logs(m: SystemModel, c: Component) -> List[Threat]:
    if c.logs_pii:
        return [Threat("I", c.id, f"{c.name} writes personal data to logs", "high",
                       "Redact or hash personal data before logging; set log retention limits.",
                       "V7.1.1 / V7.2.1")]
    return []


def r_repudiation_no_logs(m: SystemModel, c: Component) -> List[Threat]:
    if c.type in ("web_app", "api") and c.data in ("confidential", "restricted"):
        return [Threat("R", c.id, f"{c.name} has no evidence it logs security-relevant actions",
                       "medium", "Log authentication, authorization decisions and data changes with user id and time.",
                       "V7.1 / V7.2")]
    return []


def r_dos_public(m: SystemModel, c: Component) -> List[Threat]:
    if _internet_exposed(c) and c.type in ("web_app", "api"):
        return [Threat("D", c.id, f"{c.name} is internet-facing without an evidenced rate limit",
                       "medium", "Add rate limiting, request size limits and timeouts at the edge.",
                       "V13.1 / V13.2")]
    return []


def r_elevation_admin(m: SystemModel, c: Component) -> List[Threat]:
    if c.type in ("api", "web_app") and c.data == "restricted" and c.auth not in ("mfa", "mtls"):
        return [Threat("E", c.id, f"{c.name} handles restricted data without strong authorization",
                       "high", "Enforce object-level and function-level authorization server-side; "
                       "test with two accounts (see DiffAuth).", "V4.1 / V4.2")]
    return []


ELEMENT_RULES: List[Callable[[SystemModel, Component], List[Threat]]] = [
    r_spoof_no_auth, r_spoof_weak_auth, r_tamper_storage, r_info_pii_logs,
    r_repudiation_no_logs, r_dos_public, r_elevation_admin,
]


# ---------------- flow rules
def f_plain_http(m: SystemModel, f: Flow) -> List[Threat]:
    if f.protocol == "http" and f.crosses_trust_boundary:
        return [Threat("I", f.id, f"Data sent over plain HTTP from {f.source} to {f.target}",
                       "critical", "Use TLS 1.2+ (prefer 1.3) for every flow that crosses a trust boundary.",
                       "V9.1.1 / V9.1.2")]
    return []


def f_tamper_untrusted(m: SystemModel, f: Flow) -> List[Threat]:
    src = m.components[f.source]
    if f.crosses_trust_boundary and src.type == "external_actor" and f.protocol != "mtls":
        return [Threat("T", f.id, f"Input from {src.name} can be tampered with in transit or "
                       "not validated at the boundary", "medium",
                       "Validate and sanitise all input at the trust boundary; sign or authenticate "
                       "requests where possible.", "V5.1 / V5.3")]
    return []


def f_spoof_service_flow(m: SystemModel, f: Flow) -> List[Threat]:
    if f.crosses_trust_boundary and f.protocol == "tcp":
        return [Threat("S", f.id, f"Unencrypted TCP between {f.source} and {f.target} can be spoofed",
                       "high", "Use mutual TLS between services or a trusted service mesh.",
                       "V9.1 / V13.1")]
    return []


FLOW_RULES: List[Callable[[SystemModel, Flow], List[Threat]]] = [
    f_plain_http, f_tamper_untrusted, f_spoof_service_flow,
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def analyze(m: SystemModel) -> List[Threat]:
    threats: List[Threat] = []
    for c in m.components.values():
        for rule in ELEMENT_RULES:
            threats.extend(rule(m, c))
    for f in m.flows:
        for rule in FLOW_RULES:
            threats.extend(rule(m, f))
    threats.sort(key=lambda t: (SEVERITY_ORDER[t.severity], t.element, t.category))
    return threats
