# Verb -> effect table

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
Generated from humc.py (`python3 humc.py verbs`) — the table in
code is the truth; this file is its published copy.

The lead verb of a tool name implies an effect. Inference takes
the strongest effect stated anywhere — lead verb, any name word
(morphology normalized: `deleting_records` is a write), or any
exact doc verb — so a weaker lead cannot mask a stronger one.
Inference must not contradict the register; mismatch errors
quote this table. Ambiguous lead verbs refuse to guess: declare
`[effect ...]` (an on-record override also resolves misleading
verbiage, e.g. `get_deleted_items [effect read]`).

- read: check, describe, download, fetch, find, get, inspect, list, query, read, search, show, status, view
- write: add, approve, authorize, cancel, charge, commit, copy, create, delete, deploy, deposit, destroy, disable, drop, edit, enable, erase, execute, grant, import, install, issue, lock, merge, mint, modify, move, pay, post, publish, push, put, refund, register, remove, rename, reset, revoke, rotate, save, send, set, sign, transfer, truncate, unlock, update, upload, withdraw, write
- channel: await, broadcast, hold, listen, nurture, on, receive, relay, stream, subscribe, watch
- ambiguous: apply, close, handle, manage, open, prepare, process, refresh, resolve, run, start, stop, sync
- ambiguous lead verbs must declare [effect ...]; unlisted/unknown verbs are gated writes (.san) unless an effect is declared on record (round 7)
