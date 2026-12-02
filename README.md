# vpc-path

Your instance cannot reach the database. The security group looks right, the route table
looks right, and the answer is an ACL that never allowed the ephemeral return ports back in.

`vpc-path` walks the whole path in order — source security group, source network ACL, route
table, peering, destination ACL, destination security group, return path — and names the first
element that drops the packet, with the rule quoted.

It is deterministic. No model decides anything, which is why every scenario in `evals/` asserts
an exact verdict and why the same input always produces the same explanation.

## Quick start

```bash
pip install -e .
vpc-path explain 10.0.4.12 10.5.1.20 443
```

```
DENY
  blocked by security_group sg-api: no ingress rule allows tcp/5432 from 10.0.4.12
  .  1. source         subnet-edge-a   10.0.4.12 resolves to eni-web in vpc-edge, security groups ['sg-web']
  +  2. security_group sg-web          egress allows tcp/5432 to 0.0.0.0/0
  +  3. network_acl    acl-edge        egress rule 100 allows tcp/5432
  .  4. route          rtb-edge        10.5.1.20 matches 10.5.0.0/16 via pcx-edge-app
  +  5. peering        pcx-edge-app    routes exist in both directions via pcx-edge-app
  +  6. network_acl    acl-app         ingress rule 110 allows tcp/5432
  x  7. security_group sg-api          no ingress rule allows tcp/5432 from 10.0.4.12
```

Three commands: `explain` for the full chain, `blocking-rule` for one line, `peers` for
everything one address can reach on a port. Every command takes `--topology` and `--json`.

## Use it from an AI client (MCP)

Add the server to Claude Desktop, Claude Code or Cursor:

```json
{
  "mcpServers": {
    "vpc-path": {
      "command": "python3",
      "args": ["/absolute/path/to/vpc-path/mcp_server/server.py"],
      "env": { "VPC_PATH_TOPOLOGY": "/absolute/path/to/your-topology.json" }
    }
  }
}
```

Three tools are exposed: `explain_path`, `find_blocking_rule`, `list_reachable_peers`. All
read-only. Point `VPC_PATH_SOURCE=aws` at a live account (needs `pip install -e '.[aws]'`) and
the tools read your topology through the same read-only policy in
`policies/read-only-demo.json`.

The model is only ever asked to narrate a verdict the engine already computed. That is the
point: the assistant cannot invent a security group rule.

## The demo network

`evals/scenarios/demo-network.json` is a synthetic three-VPC shop with four planted faults:

| Flow | Verdict | Why |
|---|---|---|
| 10.0.4.12 → 10.5.1.20:443 | allow | peering and both ACLs in order |
| 10.0.4.12 → 10.5.1.20:5432 | deny, `sg-api` | destination security group never opened 5432 |
| 10.0.4.12 → 10.5.2.30:443 | deny, `acl-app-b` | inbound 443 open, return ports never allowed |
| 10.0.4.12 → 10.7.1.10:443 | deny, `rtb-edge` | unpeered VPC; the default route catches a private address |
| 10.0.4.12 → 203.0.113.10:443 | allow | egress path out through the internet gateway |

## Web demo

```bash
PORT=8080 python3 webapp/server.py
```

Paste a source, destination and port; get the verdict, the hop table and a shareable permalink.
Standard library only, so the container has no dependencies.

## Evaluation

```bash
python3 evals/run_evals.py   # 7 cases, each asserting verdict and blocking element
python3 -m unittest discover -s tests
```

The eval set is the point of the project: a change to the engine that flips a verdict fails the
run. New field reports become new scenarios.

## What it does not do

- It reads configuration. It cannot see drops inside an instance, a broken application bind, a
  TPROXY rule, or packets in flight.
- It evaluates one direction, plus the return window that stateless ACLs need. It does not model
  asymmetric routing across multiple paths.
- It does not check VPC endpoint policies, transit gateway route tables or firewall appliances
  yet. Those are the next three checks, not hidden gaps.
- It cannot check security groups for an address with no ENI attached; the run says so instead
  of guessing.

## Layout

```
src/vpcpath/     model, engine, fixtures, CLI, optional AWS collector
mcp_server/      stdio MCP server, three read-only tools
webapp/          demo server with permalinks
evals/           demo topology and scored scenarios
policies/        read-only IAM policy for the demo account
deploy/          container image
docs/            architecture, business case, launch plan
```

MIT licensed.
