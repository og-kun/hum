# OS-level tool sandbox

`.hum`'s approval spine decides *whether* a tool may run. The
sandbox (`hum_sandbox.py`) limits *what it can do* once running.
It applies to tools that cross a process boundary — shell
templates, JavaScript, sandboxed Python source, argv commands.
In-process Python callables registered with `register()` still run
with the harness's privileges: registering one is trusting it.
Use `register_sandboxed_python` for code you do not fully trust.
The normative description of the v2.4 mechanisms is
SPEC-v2.4-sandbox-conformance.md.

## Layers

Child-side, applied in the wrapper before `exec` (never in the
harness process, so the harness itself is never restricted):

- **Subprocess isolation** — own process group, scrubbed
  environment (allowlist only), capped stdout/stderr, wall-clock
  timeout with process-group kill.
- **POSIX rlimits** — CPU seconds, address space, file size, open
  files, process count, core dumps off.
- **`PR_SET_NO_NEW_PRIVS`** (Linux) — setuid/file-capability
  escalation is structurally unavailable.
- **Landlock** (Linux ≥ 5.13) — filesystem access confined to
  declared `read_paths`/`write_paths` plus system read+execute;
  on ABI ≥ 4, TCP bind/connect denied when `deny_network=True`.
- **seccomp-BPF** (Linux x86_64/aarch64) — privilege-escalation
  and kernel-attack syscalls (mount, ptrace, bpf, module loading,
  namespace entry, …) return EPERM; wrong-architecture exec is
  killed.

Parent-side, applied by `run_sandboxed` around spawn (v2.4):

- **macOS Seatbelt** — a deny-by-default SBPL profile generated
  from the policy (filesystem allowlist from declared paths,
  explicit network denial, process restrictions; hostile path
  names are escaped so they cannot break out of the profile)
  and applied via `sandbox-exec -p`. Capability-detected:
  darwin + `sandbox-exec` present. Profile generation is
  unit-tested on any host; the invocation path was not
  exercised on the Linux build host.
- **Windows Job Object** — active-process, committed-memory,
  and per-process CPU-time limits plus kill-on-job-close, via
  ctypes `kernel32`. Capability-detected: win32 + Job Object
  entry points present. Limit-struct construction is
  unit-tested on any host; the application path was not
  exercised on the Linux build host, assignment happens
  immediately after spawn (a brief pre-assignment window), and
  Job Objects give no filesystem/network confinement.

`sandbox_capabilities()` reports flat booleans plus a
mechanism × platform **matrix** (`available`/`reason` per cell;
`null` = exists on that platform, not probed here, detected at
runtime there) and a per-mechanism reason on this host.

## Modes

- `off` — plain subprocess (previous behaviour, the default for
  `Hum()` so existing harnesses are unchanged).
- `auto` — apply every mechanism the host supports; the result
  reports exactly which mechanisms were applied and which were
  skipped, each skip with its reason. Nothing is silent.
- `required` — fail closed with `sandbox_unavailable` *before*
  execution if any required mechanism is unavailable. Never a
  silent downgrade. The default required set is
  platform-appropriate (Linux: rlimits/no-new-privs/Landlock/
  seccomp; macOS: rlimits/Seatbelt; Windows: Job Object; other
  platforms: the Linux set, which fails closed). An explicit
  `require=(...)` always wins. `register_sandboxed_*` defaults
  to this mode.

```python
from hum import Hum
from hum_sandbox import SandboxPolicy, sandbox_capabilities

print(sandbox_capabilities())   # what this host can enforce

h = Hum(sandbox=SandboxPolicy(mode="required",
                              write_paths=["/srv/work"],
                              memory_mb=512, timeout=10))
h.register_shell("report", "make-report {day}")   # sandboxed
h.register_sandboxed_python(
    "untrusted", "def untrusted(x):\n    return x * 2\n")
```

## Honest limits

- Landlock/seccomp/no-new-privs are Linux-only; Seatbelt is
  macOS-only; Job Objects are Windows-only. `required` mode
  refuses on a host missing a required mechanism; the matrix
  says exactly what each platform gets.
- The macOS/Windows invocation paths are capability-detected
  and their pure parts (profile generation, limit-struct
  construction, wrap/decision logic, fail-closed simulation)
  are unit-tested, but they were **not run on macOS/Windows**
  for this release. Treat first deployment there as a
  verification step, not a formality.
- On Windows there is no filesystem or network confinement
  (Job Objects bound resources/processes only), and job
  assignment has a brief post-spawn window.
- `sandbox-exec` is deprecated by Apple; if a future macOS
  removes it, detection reports Seatbelt unavailable and
  `required` fails closed rather than downgrading.
- The seccomp filter is a denylist, not an allowlist: it blocks
  known escalation paths, it does not prove a tool harmless.
  Landlock confinement is the stronger filesystem guarantee.
- Network denial covers TCP bind/connect via Landlock (ABI ≥ 4)
  and all network operations via Seatbelt `deny network*`;
  on Linux, UDP and Unix sockets are not covered by Landlock.
- Async/channel tools run in-process and are not sandboxed.
