# Business case

Two versions, because they answer different questions: the public project is what earns credit,
the internal deployment is what a team pays for.

## A. The public project

**Cost.** Hosting on a free tier (Cloudflare Pages plus one small container) is under $20 a
month, and the demo path touches no AWS account. Build time is four working weekends: engine,
MCP layer, demo page, evals.

**Return.** A link a hiring manager can open during a call, a repository they can read after it,
and the three numbers that signal adoption: installs, stars, and issues or pull requests from
people you have never met. Those convert into interviews more reliably than another certificate.

**Risk.** Nobody finds it. Mitigation is in `launch-plan.md`: the demo page answers a search
phrase people actually type, and the server is listed in the MCP directories where engineers
browse.

## B. The internal deployment

Aimed at a platform or network team running 100+ AWS accounts.

**Problem.** Path faults are diagnosed by hand, across four control planes, usually under
incident pressure. Network ACLs and missing peering routes are the two that take longest because
they do not appear in the console the engineer is already staring at.

**Value model.** Every input below is an assumption to measure in week one, not a claim.

| Input | Assumption | Source of truth |
|---|---|---|
| Path-related tickets per month | 40 | ticket labels, first week |
| Time per ticket before the tool | 45 minutes | sampling ten closed tickets |
| Time per ticket after | 10 minutes | same tickets replayed |
| Engineer loaded cost | $100/hour | finance |

40 tickets × 35 minutes saved = 23 hours a month, about $2,300. That is modest on its own, which
is why the case rests on the second number: incident time-to-hypothesis. If a third of the
monthly incidents involve a suspected path fault, and each takes 20 minutes of hand-checking
before a hypothesis, the tool removes roughly seven hours of incident clock per month, spread
across the people whose attention is most expensive.

**Cost to build.** Roughly 60 hours to production: topology collector, audit-log integration,
IAM role per account, and the "why did this change" diff. The public project is most of it.

**Why it gets approved.** It needs no new vendor, runs with a read-only role that a security
reviewer can read in one screen, and produces an artifact (the hop table) that can be pasted
into the ticket.

## C. What to measure

- Tickets resolved without escalation.
- Minutes from alert to hypothesis on path-related incidents.
- Replay accuracy: verdicts checked against the incident's eventual root cause.
- Adoption: weekly active engineers, and share of path tickets that include a hop table.

## D. When to stop

If replay accuracy against historical root causes sits below 80% after two iterations, the
modelling is wrong and more features will not fix it. Publish the finding and stop.
