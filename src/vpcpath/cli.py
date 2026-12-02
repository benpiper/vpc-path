"""Command line: python -m vpcpath explain 10.0.4.12 10.0.5.20 443 --topology demo-network.json"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import explain, find_blocking_rule, list_reachable_peers
from .fixtures import load


def _topology_path(given):
    """Prefer the given file, then ./evals/scenarios, then the packaged copy."""
    if given:
        return given
    local = Path("evals/scenarios/demo-network.json")
    if local.exists():
        return str(local)
    return str(Path(__file__).resolve().parent.parent.parent / "evals/scenarios/demo-network.json")


def _render(result: dict) -> str:
    lines = []
    verdict = result["verdict"].upper()
    lines.append(f"{verdict}")
    if result["blocked_by"]:
        b = result["blocked_by"]
        lines.append(f"  blocked by {b['layer']} {b['id']}: {b['detail']}")
    for hop in result["hops"]:
        mark = {"allow": "+", "deny": "x", "info": "."}[hop["result"]]
        lines.append(f"  {mark} {hop['step']:>2}. {hop['layer']:<14} {hop['subject']:<22} {hop['detail']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vpcpath", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    e = sub.add_parser("explain", help="full hop-by-hop evaluation")
    b = sub.add_parser("blocking-rule", help="just the first blocking element")
    p = sub.add_parser("peers", help="what one address can reach")

    for sp in (e, b):
        sp.add_argument("source")
        sp.add_argument("destination")
        sp.add_argument("port", nargs="?", type=int, default=443)
        sp.add_argument("--protocol", default="tcp")
        sp.add_argument("--topology", default=None)
        sp.add_argument("--json", action="store_true")

    p.add_argument("source")
    p.add_argument("port", nargs="?", type=int, default=443)
    p.add_argument("--topology", default=None)
    p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    topology = load(_topology_path(args.topology))

    if args.command == "explain":
        result = explain(topology, args.source, args.destination, args.port, args.protocol)
        print(json.dumps(result, indent=2) if args.json else _render(result))
        return 0 if result["verdict"] == "allow" else 1

    if args.command == "blocking-rule":
        result = find_blocking_rule(topology, args.source, args.destination,
                                    args.port, args.protocol)
        print(json.dumps(result, indent=2) if args.json else result["summary"])
        return 0 if result["allowed"] else 1

    rows = list_reachable_peers(topology, args.source, args.port)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            state = "reachable" if row["reachable"] else f"blocked by {row['blocked_by']}"
            print(f"{row['ip']:<16} {row['peer']:<12} {row['vpc']:<12} {state}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
