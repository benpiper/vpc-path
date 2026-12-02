# Launch plan

The build is half the work. This is the other half, in the order it happens.

## Before anything is public

- Evals green, README honest about limits, demo page banner stating it is a synthetic account.
- A sixty-second terminal recording at the top of the README, showing one denied flow and the
  blocking rule. Re-record if the output changes.
- An `examples/` folder with two saved topologies from real (sanitised) shops, so people can see
  what a capture looks like before running anything against their own account.

## Week one: make it findable

| Where | What | Why |
|---|---|---|
| Demo page | One page per common question: "why is my security group blocking traffic", "why can't my subnet reach a peered VPC" | Search traffic lands on the page that answers the question, with the tool embedded |
| MCP directories | List the server (`glama`, `mcp.so`, awesome-mcp-servers) | Engineers browse there for tools; listings outlive posts |
| GitHub | Topics `aws`, `vpc`, `networking`, `mcp-server`, `troubleshooting` | Repo discovery |
| PyPI | `pip install vpc-path` | Removes the clone step, which is where half of the interested visitors stop |

## Week two: one launch, three rooms

- Show HN, framed as a problem solved rather than a product: "Why your VPC traffic is dropped".
- r/aws and r/devops, one post each, with a real broken path from the demo account.
- LinkedIn, one post, linking the demo page rather than the repo.

No launch on more than one room per day: each post needs someone awake to answer questions, and
the answers are the marketing.

## Ongoing

- Every field report that arrives as an issue becomes a scenario in `evals/` and a line in the
  changelog. That is the loop that makes the project credible: it learns from real failures.
- A short post per month on one class of failure. Written from the eval folder, not from theory.
- Keep the honest-limits section current. Removing a limit is a post.

## Metrics that go on the résumé

- Installs per month (`pip` download stats).
- GitHub stars and, more importantly, issues and pull requests from outside contributors.
- Demo page sessions and permalinks shared.
- Verdict accuracy replayed against reported incidents.

Three outside contributors on this say more than any certification, because they prove someone
other than the author found it worth fixing.
