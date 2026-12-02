# Architecture

## Surfaces

1. **Library and CLI** — the deterministic engine. Everything else is a thin wrapper.
2. **MCP server (stdio)** — three read-only tools for Claude, Cursor and any MCP client. The
   model narrates a verdict the engine produced; it never computes one.
3. **Web demo** — a form, a hop table, and a permalink per result. Standard library, one
   process, no database beyond a JSONL file.
4. **Remote MCP endpoint (later slice)** — the same engine behind Streamable HTTP, pinned to
   the demo account, so someone can add it to a client by URL with nothing installed.

## Request path

```
input (src, dst, port)
  → resolve source ENI and subnet
  → resolve destination ENI, VPC and subnet
  → SG egress → ACL egress → route (longest prefix) → peering (both directions)
  → ACL ingress → SG ingress → return window on both ACLs
  → first deny becomes the verdict; every check is kept as a hop
```

The engine is pure: `explain(topology, src, dst, port)` has no I/O, no clock, no randomness.
That is what makes the eval fixtures meaningful.

## Data model

`Topology` holds VPCs, subnets, ENIs, security groups, network ACLs, route tables, peerings and
gateways. `fixtures.py` loads it from JSON; `aws_source.py` builds it from eight `Describe*`
calls using the policy in `policies/read-only-demo.json`. The engine cannot tell the two apart,
so a saved capture replays exactly what a live account would produce.

## Demo account

Four synthetic VPCs and three ENIs with planted faults, committed as JSON. Nothing in the demo
path talks to AWS, so the public surface has no credentials at all and cannot be abused into
someone else's account.

## Deliberate limits

- Configuration-level only: no packet capture, no instance-internal checks.
- One direction plus the ACL return window; asymmetric multi-path routing is out of scope.
- Endpoint policies, transit gateway route tables and firewall appliances are known gaps, listed
  in the README rather than discovered by a user.

## Why the model is on a leash

The failure mode for AI tooling in network operations is a confident wrong answer that costs an
outage. Here the assistant can summarise, explain and suggest a next question, but the verdict
and the blocking rule come from code with a test for each case.
