# .hum v2.4 — sandbox portability + multi-language conformance runner

Status: package 2.4.0. Spec frozen at 1.8; no existing wire
format changes. This document specifies the additive 2.4
mechanisms: per-platform sandbox capability reporting, the
macOS Seatbelt and Windows Job Object sandbox layers, and the
standalone multi-language conformance runner. It narrows
checklist §10 (sandbox substrate portability) and closes the
§8 residual (standalone multi-language runner). What was not
exercised on the Linux build host is stated as such; nothing
here claims macOS/Windows verification that did not happen.

## 1. Capability matrix

`sandbox_capabilities()` returns flat booleans per mechanism
(back-compatible) plus:

- `platform_family`: `linux` | `darwin` | `win32` | `other`;
- `matrix`: mechanism × platform-family →
  `{available, reason}`, where `available` is `true`/`false`
  for the current host and for mechanism/platform combinations
  that do not exist (e.g. Landlock on darwin), and `null` —
  "exists there, not probed here, detected at runtime there" —
  otherwise. A `null` cell is never a claim of availability.
- `reasons`: one human-readable reason per mechanism on this
  host (e.g. `Seatbelt is macOS-only`, `sandbox-exec not found
  on PATH`, `Landlock ABI 8`).

Mechanisms: `subprocess`, `rlimits`, `no_new_privs`,
`landlock`, `seccomp`, `seatbelt`, `job_object`. The first
five are as in v2.2/v2.3; `seatbelt` and `job_object` are
parent-side (applied by `run_sandboxed` around spawn, because
their OS interfaces are spawn-time), the rest child-side
(applied in the wrapper before exec).

Detection is capability-based, never version-string guessing:
Seatbelt requires darwin **and** `sandbox-exec` on PATH; Job
Object requires win32 **and** the kernel32 entry points
(`CreateJobObjectW`, `SetInformationJobObject`,
`AssignProcessToJobObject`, `CloseHandle`) to be present.

## 2. Modes and required sets

Modes are unchanged (`off` / `auto` / `required`), with two
portability rules:

- The default required set is platform-appropriate: Linux
  `rlimits + no_new_privs + landlock + seccomp`; macOS
  `rlimits + seatbelt`; Windows `job_object`; any other
  platform gets the Linux set, which fails closed there rather
  than silently running with less. An explicit `require=(...)`
  always wins.
- `required` never silently downgrades: if any required
  mechanism is unavailable — or a required parent-side
  mechanism cannot be constructed (e.g. a Seatbelt profile
  cannot be generated for the policy's paths) — execution is
  refused before spawn with `sandbox_unavailable` naming each
  missing mechanism and its reason. `auto` applies every
  mechanism the host supports and reports exactly which were
  applied and which were skipped, each skip with its reason;
  every non-`subprocess` mechanism is accounted for in the
  report.

## 3. macOS Seatbelt layer

`seatbelt_profile(policy, executable=None)` generates a
deny-by-default SBPL profile from the policy. It is a pure
function, unit-tested on any host (golden profiles in
`test_hum_v24`):

- `(version 1)`, `(deny default)`;
- process: `process-exec` (restricted to the literal
  `executable` when given), `process-fork` allowed only when
  the policy process budget exceeds 1, `signal (target self)`,
  `sysctl-read`;
- filesystem: `file-read*` subpath grants for declared
  `read_paths` plus, when `include_system_paths`, the macOS
  system surface (`/usr/lib`, `/usr/bin`, `/usr/share`, `/bin`,
  `/sbin`, `/System/Library`, `/Library/Apple`, `/etc/ssl`,
  `/private/etc/ssl`); `file-read* file-write*` subpath grants
  for `write_paths` and the workdir (a write grant wins over a
  read grant for the same path; duplicates are dropped);
  `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`
  literal read/write;
- network: explicit `(deny network*)` when `deny_network`,
  else `(allow network*)`.

Path escaping is injection-safe: backslash and double-quote
are escaped inside the SBPL string literal, so a hostile path
such as `/tmp/x") (allow default) ("` cannot break out of its
literal (negative tests pin this). Control characters
(including newline) in policy paths are refused at policy
validation on every platform; non-absolute paths are refused
by profile generation (`bad_sandbox_policy`) — fail closed,
never a mangled profile.

Invocation: when Seatbelt is capability-detected,
`run_sandboxed` wraps the spawn as
`sandbox-exec -p <profile> <wrapper…>`, adding the wrapper
interpreter's own read paths to the profile grants. The wrap
decision (`_seatbelt_wrap`) is pure given capabilities and is
unit-tested with simulated darwin capabilities; actually
running under `sandbox-exec` was **not** exercised on the
Linux build host and is not claimed verified. Note
`sandbox-exec` is deprecated by Apple but remains the
supported command-line Seatbelt interface; if a future macOS
removes it, capability detection reports `seatbelt`
unavailable and `required` mode fails closed.

## 4. Windows Job Object layer

`job_object_limits(policy)` builds a
`JOBOBJECT_EXTENDED_LIMIT_INFORMATION` struct from the policy:
active-process limit (`processes`), per-process committed
memory limit (`memory_mb`), per-process user-time limit
(`cpu_seconds`, in 100ns units), and kill-on-job-close so the
whole tree dies with the job handle. Struct construction is
pure and unit-tested on any host (field values, limit flags,
layout offsets).

Application is win32-only via ctypes `kernel32`:
`CreateJobObjectW` → `SetInformationJobObject` →
`AssignProcessToJobObject`, immediately after spawn; any
failure kills the process and raises `sandbox_unavailable`
rather than running unlimited. The job handle is closed after
the process exits (kill-on-job-close reaps survivors). The
wrapper report travels via a file in the workdir on Windows
(`pass_fds` is POSIX-only).

Honest limits, not verified on the Linux build host: the
ctypes application path has not run on Windows; assignment
happens immediately after spawn, so a brief pre-assignment
window exists (no `CREATE_SUSPENDED` resume dance — `Popen`
does not expose the thread handle); Job Objects provide no
filesystem or network confinement, so on Windows the sandbox
bounds resources and process count but does not confine paths
or network. That residual is why §10 remains partial.

## 5. Standalone multi-language conformance runner

`tools/conformance_runner.py` is one command that runs
`conformance/vectors.json` against every implementation in
the tree:

```
python3 tools/conformance_runner.py [--json] [--only a,b]
    [--vectors PATH] [--timeout SECONDS] [--strict]
    [--toolchains DIR]
```

- `python` — the reference; executes every section via
  `hum_conformance` (173/173).
- `go` / `typescript` / `rust` — the binary-format SDKs in
  `sdk/`; execute the `binary` section (61 vectors) in a
  generated harness, byte-equality against the pinned hex /
  signing bytes / SHA-256 digest and exact error codes on
  reject vectors. (Rust std has no SHA-256, so hash vectors
  pin the signing bytes there; the digest is pinned by the
  python/go/typescript runs.) Every other section is reported
  skipped-with-reason — the SDK does not implement that
  surface — and never counted as pass.
- `c` — reported unavailable-with-reason: the tree has no C
  binary-format implementation (the codegen C target generates
  harness client code, not a binary codec). Its vectors are
  listed as skipped, not silently dropped.

An implementation whose toolchain is missing (found on PATH,
then `$HUM_TOOLCHAINS` / `--toolchains`) is likewise
skipped-with-reason. Each external harness runs in a temp
directory with a bounded per-implementation timeout; a compile
failure, timeout, or missing per-vector result fails that
implementation's covered vectors with the reason and does not
abort the others. Exit code is 0 only when at least one vector
ran and nothing that ran failed; `--strict` also fails on any
skip. The runner is embeddable (`run_all` +
`CallableImplementation`) and its accounting is unit-tested
with a fake implementation plus a real bounded python +
typescript run in `test_hum_v24`; CI's e2e job runs it for
python/go/rust.

Measured on the build host (2026-12-16): python 173/173,
go 61/61, typescript 61/61, rust 61/61, c 0 run / 173 skipped
with reason; totals 356 passed, 0 failed, 509 skipped (every
skip listed with its reason).
