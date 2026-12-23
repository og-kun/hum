# .hum Bundle Routing + Transport Binding (v2.2, unreleased)

Status: unreleased workspace work on top of v2.2.0. Implements
`hum_routing.py`, closing the CHECKLIST-AUDIT §5 gap ("no routing
protocol and no transport binding").

## Routing decisions
- Contact graph: undirected weighted links between named nodes.
- `decide(destination)` -> `{next_hop, path, cost, reason}` via
  Dijkstra (reason `dijkstra`), static override (reason `static`),
  local delivery (reason `local`), or `None` = no route known.
- No route is not an error in a DTN: the bundle stays stored.
  With `opportunistic=True`, an unrouted bundle is handed to a
  peer (reason `opportunistic`) and custody moves with it.

## Transport binding (HTTP)
- `POST /hum/bundle` — one bundle JSON in, store status dict out;
  `custody_ack` included when custody is accepted.
- `GET /hum/bundle/summary` — anti-entropy summary.
- `POST /hum/bundle/sync` — `{summary}` in, `{summary, bundles}`
  out: bundles the requester lacks (capped, expired excluded).
- Bounded concurrency (64), 2.2 MB body cap, duplicate/bad
  Content-Length refused, tampered bundles refused fail-closed
  with stable error codes. TLS via optional ssl_context, same as
  serve_machine.

## Custody over the wire
The ack returned over HTTP is applied through the untrusted path:
signature must verify, signer == source == named custodian,
addressed to this node. A forged/unsigned ack leaves custody
retained (`retained_untrusted_ack`). Sync never transfers custody.

## Honest limits
- Routing is contact-graph Dijkstra + static + opportunistic;
  no link-state gossip protocol yet (graph is operator-supplied).
- HTTP binding only; no UDP/serial/radio carriage yet.
- Exactly-once remains bounded by seen-set caps (v1.2 limit).
