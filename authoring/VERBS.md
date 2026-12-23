# Verb -> effect table

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
Generated from humc.py (`python3 humc.py verbs`) — the table in
code is the truth; this file is its published copy.

The lead verb of a tool name implies an effect. Inference must
not contradict the register; mismatch errors quote this table.
Ambiguous lead verbs refuse to guess: declare `[effect ...]`.

- read: check, describe, fetch, find, get, inspect, list, query, read, search, show, status
- write: add, create, delete, deploy, execute, mint, move, pay, post, publish, put, remove, revoke, rotate, save, send, set, update, write
- channel: await, hold, listen, nurture, on, receive, relay, stream, subscribe, watch
- ambiguous: apply, close, handle, manage, open, prepare, process, refresh, resolve, run, start, stop, sync
- ambiguous lead verbs must declare [effect ...]; unlisted verbs infer from the doc, default read
