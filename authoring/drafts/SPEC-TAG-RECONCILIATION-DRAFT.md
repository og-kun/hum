# SPEC tag reconciliation — DRAFT (not a spec, not merged)

Finding: the Binary v2 draft codec renumbered core tags
(bool `0x01`+payload, int `0x02`, string `0x04`, bytes `0x05`,
list `0x06`, dict `0x07` with tagged keys, no float). SPEC-v1.6
core is `0x00` null, `0x01` false, `0x02` true, `0x03` int,
`0x04` float, `0x05` string, `0x06` bytes, `0x07` list,
`0x08` dict (raw length-prefixed sorted keys), `0x09–0xFF`
reserved, decoders refuse. The draft would silently misread
every v1 value. It must not ship as-is.

Reconciled rule (`python/hum_binary_reconciled.py`):
- Core tags are exactly v1, forever. V1 golden bytes verified:
  `[1,"a",null]` = `0703030205016100`;
  `{"b":1,"a":[true,null]}` = `080201610702020001620302`.
- New tags claim only v1-reserved space: `0x09` decimal,
  `0x0A` time, `0x0B` duration, `0x0C` schema-bound,
  `0x0D` error, `0x0E` extension (critical flag).
- A v1 decoder refuses `0x09+` recursively — nested inside
  lists/dicts too, not just top-level (`binary_bad_tag`).
- Framing is v1's `"HUMB"` + version byte (`0x01`/`0x02`) +
  uvarint length. The `HUM\0` + varint-flags draft frame is
  superseded; unknown versions refuse.
- Signing domains stay disjoint: `.hum/binary-canonical/v1`
  vs `/v2`, each + NUL + encoding. No transplant either way.
- Caps (v1.6 §7) apply to v2 too: 16 MiB, depth 64, 1M nodes;
  counts checked against remaining bytes before allocating.
- Floats: finite binary64 BE, `-0.0` refused on decode,
  normalized on encode; `1.0` ≠ `1`.

Open: extension-id registry allocation, schema-bound manifest
verification on decode (hash known? tool/version match?),
streaming/multiplexing, negotiation handshake, golden vectors
for new tags in every SDK, CI execution per language.
