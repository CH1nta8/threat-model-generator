from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .model import ModelError, load_model
from .render import markdown
from .rules import analyze


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="threatmodel",
        description="Generate a STRIDE threat model and Markdown report from a JSON system description.")
    p.add_argument("--version", action="version", version=f"threatmodel {__version__}")
    p.add_argument("model", help="system description (JSON)")
    p.add_argument("-o", "--output", help="write the Markdown report to this file")
    p.add_argument("--fail-on", choices=["critical", "high"],
                   help="exit 1 if any threat is at or above this severity (for CI)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        model = load_model(args.model)
    except ModelError as exc:
        print(f"Model error: {exc}", file=sys.stderr)
        return 2
    threats = analyze(model)
    report = markdown(model, threats)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        counts = {s: sum(1 for t in threats if t.severity == s) for s in ("critical", "high", "medium", "low")}
        print(f"Report written to {args.output}: {len(threats)} threats {counts}", file=sys.stderr)
    else:
        print(report)
    if args.fail_on:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        if any(order[t.severity] <= order[args.fail_on] for t in threats):
            return 1
    return 0
