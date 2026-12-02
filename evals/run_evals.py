#!/usr/bin/env python3
"""Score the engine against recorded scenarios.

Each case names a topology, a flow, and the verdict the engine must return. The
run fails on any mismatch, which is what lets the project claim an eval gate in
the README instead of claiming correctness.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from vpcpath.engine import explain  # noqa: E402
from vpcpath.fixtures import load  # noqa: E402

SCENARIOS = Path(__file__).parent / "scenarios"


def main() -> int:
    cases = json.loads((SCENARIOS / "cases.json").read_text())
    topologies = {}
    passed = failed = 0
    for case in cases:
        name = case["topology"]
        if name not in topologies:
            topologies[name] = load(SCENARIOS / name)
        result = explain(topologies[name], case["source"], case["destination"],
                         case.get("port", 443), case.get("protocol", "tcp"))
        want = case["expect"]
        got_blocker = (result["blocked_by"] or {}).get("id")
        ok = result["verdict"] == want["verdict"] and got_blocker == want["blocked_by"]
        if ok:
            passed += 1
            print(f"PASS  {case['name']}")
        else:
            failed += 1
            print(f"FAIL  {case['name']}")
            print(f"      expected {want['verdict']} blocked_by={want['blocked_by']}")
            print(f"      got      {result['verdict']} blocked_by={got_blocker}")
            for hop in result["hops"]:
                print(f"        {hop['result']:<5} {hop['layer']:<14} {hop['subject']:<20} {hop['detail']}")
    print(f"\n{passed} passed, {failed} failed, {passed + failed} cases")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
