"""OS-level tool sandbox for .hum (checklist section 10).

Registered Python callables run in-process by design; registering one
is trusting that code.  This module is the isolation layer for tools
that already cross a process boundary -- shell templates, JavaScript,
sandboxed Python source, and arbitrary argv commands -- so a
compromised or hostile tool does not automatically run with the
owner's full privileges.

Layers, applied in the child before ``exec`` (never in the harness
process, so the harness itself is never restricted):

- subprocess isolation: own process group, scrubbed environment,
  capped stdout/stderr, wall-clock timeout with group kill;
- POSIX rlimits: CPU, address space, file size, open files,
  processes, core dumps off;
- ``PR_SET_NO_NEW_PRIVS`` so setuid/file-capability escalation is
  structurally unavailable;
- Landlock (Linux >= 5.13): filesystem access limited to declared
  read/write paths (plus system read+execute), and, on ABI >= 4,
  TCP bind/connect denied when ``deny_network``;
- seccomp-BPF (x86_64/aarch64): a denylist of privilege-escalation
  and kernel-attack syscalls (mount, ptrace, bpf, module loading,
  namespace entry, ...) returns EPERM; wrong-arch exec is killed.

Parent-side layers (v2.4, applied by ``run_sandboxed`` around the
child, because the OS interface is spawn-time, not in-child):

- macOS Seatbelt: a deny-by-default SBPL profile generated from
  the policy (filesystem allowlist from declared paths, explicit
  network denial, process restrictions) and applied via
  ``sandbox-exec -p``.  Profile generation is pure and unit-tested
  on any host, including injection-safe path escaping; the
  invocation path is capability-detected (darwin +
  ``sandbox-exec`` present) and was not exercised on the Linux
  build host.
- Windows Job Objects: process-count, committed-memory, and
  per-process CPU-time limits plus kill-on-job-close, built as a
  ``JOBOBJECT_EXTENDED_LIMIT_INFORMATION`` struct (construction
  unit-tested on any host) and applied via ctypes ``kernel32``
  only on win32, capability-detected.  Not exercised on the
  Linux build host; assignment happens immediately after spawn,
  so a brief pre-assignment window exists (documented in
  docs/SANDBOX.md).

Modes: ``off`` (plain subprocess), ``auto`` (apply every mechanism
the host supports, report exactly what applied and what was
skipped with reasons), ``required`` (fail closed with
``sandbox_unavailable`` *before* execution if any required
mechanism is unavailable; the default required set is
platform-appropriate -- Linux: rlimits/no-new-privs/Landlock/
seccomp, macOS: rlimits/Seatbelt, Windows: Job Object, anything
else: the Linux set, which fails closed).  Capability detection
is explicit and reported as a mechanism x platform matrix;
nothing silently downgrades in required mode.

Stdlib only.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

MECHANISMS = ("subprocess", "rlimits", "no_new_privs", "landlock",
              "seccomp", "seatbelt", "job_object")
# Applied inside the child wrapper before exec vs by the parent
# around spawn (Seatbelt wraps the command; a Job Object is
# assigned to the spawned process).
_CHILD_MECHANISMS = ("rlimits", "no_new_privs", "landlock",
                     "seccomp")
_PARENT_MECHANISMS = ("seatbelt", "job_object")
MODES = ("off", "auto", "required")
# Which platform families each mechanism exists on at all.
_MECHANISM_PLATFORMS = {
    "subprocess": ("linux", "darwin", "win32", "other"),
    "rlimits": ("linux", "darwin", "other"),
    "no_new_privs": ("linux",),
    "landlock": ("linux",),
    "seccomp": ("linux",),
    "seatbelt": ("darwin",),
    "job_object": ("win32",),
}
_PLATFORM_FAMILIES = ("linux", "darwin", "win32", "other")
# Test seam: set to a sys.platform value to simulate another host.
# Production code never sets this.
_PLATFORM_OVERRIDE = None
_MAX_PATHS = 64
_MAX_PATH_CHARS = 4096
_MAX_ARGV = 256
_MAX_ARG_CHARS = 65536
_MAX_OUTPUT = 64 * 1024 * 1024
_SYSTEM_READ = ("/usr", "/lib", "/lib64", "/bin", "/sbin",
                "/etc/ssl", "/etc/ca-certificates", "/dev/null",
                "/dev/zero", "/dev/urandom", "/dev/random")
# macOS system read+execute surface for the Seatbelt profile:
# dyld shared cache, system frameworks, and the standard tool
# directories.  Deliberately no home-directory or /private paths.
_DARWIN_SYSTEM_READ = ("/usr/lib", "/usr/bin", "/usr/share",
                       "/bin", "/sbin", "/System/Library",
                       "/Library/Apple", "/etc/ssl",
                       "/private/etc/ssl")
_DARWIN_DEVICES = ("/dev/null", "/dev/zero", "/dev/urandom",
                   "/dev/random")


def _platform_name():
    return _PLATFORM_OVERRIDE or sys.platform


def _platform_family(name=None):
    name = _platform_name() if name is None else name
    if name.startswith("linux"):
        return "linux"
    if name == "darwin":
        return "darwin"
    if name.startswith("win"):
        return "win32"
    return "other"


def _default_required(family=None):
    """Default required-mechanism set per platform family.
    Unknown families get the Linux set, which fails closed there
    rather than silently running with less."""
    family = _platform_family() if family is None else family
    if family == "darwin":
        return ("rlimits", "seatbelt")
    if family == "win32":
        return ("job_object",)
    return ("rlimits", "no_new_privs", "landlock", "seccomp")


class SandboxError(Exception):
    """Structured sandbox refusal/failure; ``code`` is registered
    in hum_errors.ERROR_REGISTRY."""

    def __init__(self, message, code="sandbox_failed", hint=None):
        super().__init__(message)
        self.code = code
        self.hint = hint

    def to_dict(self):
        out = {"error": str(self), "code": self.code}
        if self.hint:
            out["hint"] = self.hint
        return out


def _has_control_chars(text):
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


class SandboxPolicy:
    """Declarative sandbox policy.  Plain data; ``to_dict`` /
    ``from_dict`` round-trip for the child wrapper."""

    __slots__ = ("mode", "require", "cpu_seconds", "memory_mb",
                 "file_size_mb", "open_files", "processes",
                 "timeout", "max_output_bytes", "read_paths",
                 "write_paths", "workdir", "deny_network",
                 "include_system_paths", "env")

    def __init__(self, mode="auto", require=(), cpu_seconds=30,
                 memory_mb=1024, file_size_mb=64, open_files=256,
                 processes=128, timeout=30.0,
                 max_output_bytes=1024 * 1024, read_paths=(),
                 write_paths=(), workdir=None, deny_network=True,
                 include_system_paths=True, env=None):
        self.mode = mode
        self.require = tuple(require)
        self.cpu_seconds = cpu_seconds
        self.memory_mb = memory_mb
        self.file_size_mb = file_size_mb
        self.open_files = open_files
        self.processes = processes
        self.timeout = timeout
        self.max_output_bytes = max_output_bytes
        self.read_paths = tuple(read_paths)
        self.write_paths = tuple(write_paths)
        self.workdir = workdir
        self.deny_network = bool(deny_network)
        self.include_system_paths = bool(include_system_paths)
        self.env = dict(env or {})
        self.validate()

    def validate(self):
        def bad(msg):
            raise SandboxError(msg, code="bad_sandbox_policy",
                               hint="Fix the SandboxPolicy fields; "
                                    "nothing was executed.")
        if self.mode not in MODES:
            bad(f"sandbox mode must be one of {MODES}")
        for m in self.require:
            if m not in MECHANISMS:
                bad(f"unknown sandbox mechanism {m!r}")
        for name, val, lo, hi in (
                ("cpu_seconds", self.cpu_seconds, 1, 3600),
                ("memory_mb", self.memory_mb, 16, 1 << 20),
                ("file_size_mb", self.file_size_mb, 1, 1 << 20),
                ("open_files", self.open_files, 8, 65536),
                ("processes", self.processes, 1, 65536),
                ("max_output_bytes", self.max_output_bytes, 1024,
                 _MAX_OUTPUT)):
            if type(val) is not int or not lo <= val <= hi:
                bad(f"{name} out of bounds")
        if not isinstance(self.timeout, (int, float)) \
                or isinstance(self.timeout, bool) \
                or not 0 < self.timeout <= 3600:
            bad("timeout out of bounds")
        for label, paths in (("read_paths", self.read_paths),
                             ("write_paths", self.write_paths)):
            if len(paths) > _MAX_PATHS:
                bad(f"{label} exceeds {_MAX_PATHS} entries")
            for p in paths:
                if not isinstance(p, str) or not p \
                        or len(p) > _MAX_PATH_CHARS \
                        or _has_control_chars(p):
                    bad(f"{label} entry malformed")
        if self.workdir is not None and (
                not isinstance(self.workdir, str)
                or len(self.workdir) > _MAX_PATH_CHARS
                or _has_control_chars(self.workdir)):
            bad("workdir malformed")
        for k, v in self.env.items():
            if not isinstance(k, str) or not k or "=" in k \
                    or not isinstance(v, str):
                bad("env entries must be str->str")
        return self

    def required_mechanisms(self):
        if self.require:
            return tuple(self.require)
        if self.mode == "required":
            return _default_required()
        return ()

    def to_dict(self):
        return {k: (list(getattr(self, k))
                    if k in ("require", "read_paths", "write_paths")
                    else getattr(self, k)) for k in self.__slots__}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise SandboxError("sandbox policy must be an object",
                               code="bad_sandbox_policy")
        unknown = set(data) - set(cls.__slots__)
        if unknown:
            raise SandboxError(
                f"unknown sandbox policy fields {sorted(unknown)}",
                code="bad_sandbox_policy")
        return cls(**data)

    @classmethod
    def coerce(cls, policy):
        if policy is None:
            return cls(mode="off")
        if isinstance(policy, cls):
            return policy.validate()
        if isinstance(policy, dict):
            return cls.from_dict(policy)
        if isinstance(policy, str):
            return cls(mode=policy)
        raise SandboxError("sandbox policy must be SandboxPolicy, "
                           "dict, mode string, or None",
                           code="bad_sandbox_policy")


# -- capability detection ------------------------------------------------

def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _landlock_abi():
    if not _platform_name().startswith("linux"):
        return 0
    try:
        libc = _libc()
        r = libc.syscall(444, None, 0, 1)  # CREATE_RULESET_VERSION
        return int(r) if r > 0 else 0
    except Exception:
        return 0


def _seccomp_mode():
    if not _platform_name().startswith("linux"):
        return None
    try:
        libc = _libc()
        r = libc.prctl(21, 0, 0, 0, 0)  # PR_GET_SECCOMP
        return int(r) if r >= 0 else None
    except Exception:
        return None


def _has_resource():
    try:
        import resource  # noqa: F401
        return True
    except ImportError:
        return False


def _job_object_probe():
    """True iff win32 kernel32 exposes the Job Object entry
    points.  Detection only; creates nothing."""
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        return all(hasattr(kernel32, name) for name in (
            "CreateJobObjectW", "SetInformationJobObject",
            "AssignProcessToJobObject", "CloseHandle"))
    except Exception:
        return False


_CAPS = None


def _detect_capabilities(platform_name, arch, which, has_resource,
                         landlock_abi, seccomp_mode,
                         job_object_probe):
    """Pure capability detection from injected probes, so every
    platform's shape is unit-testable on any host.  Returns the
    flat capability dict (back-compatible keys) plus ``matrix``:
    mechanism x platform-family -> {available, reason}, where
    ``available`` is True/False for this host and for
    mechanism/platform combinations that do not exist, and None
    ("exists there, not probed here") otherwise."""
    family = _platform_family(platform_name)
    sandbox_exec = which("sandbox-exec") \
        if family == "darwin" else None
    flat = {
        "platform": platform_name,
        "platform_family": family,
        "arch": arch,
        "subprocess": True,
        "rlimits": bool(has_resource) and family != "win32",
        "no_new_privs": family == "linux",
        "landlock": family == "linux" and landlock_abi > 0,
        "landlock_abi": landlock_abi if family == "linux" else 0,
        "landlock_network": family == "linux"
                            and landlock_abi >= 4,
        "seccomp": family == "linux" and arch in _SECCOMP_ARCH,
        "seccomp_mode": seccomp_mode if family == "linux" else None,
        "seatbelt": family == "darwin" and bool(sandbox_exec),
        "sandbox_exec": sandbox_exec,
        "job_object": family == "win32" and bool(job_object_probe),
    }
    reasons_here = {
        "subprocess": "subprocess isolation always available",
        "rlimits": ("POSIX resource module present"
                    if flat["rlimits"] else
                    "no POSIX rlimits on this platform"
                    if family == "win32" else
                    "resource module unavailable"),
        "no_new_privs": ("PR_SET_NO_NEW_PRIVS (Linux)"
                         if flat["no_new_privs"] else
                         "PR_SET_NO_NEW_PRIVS is Linux-only"),
        "landlock": (f"Landlock ABI {landlock_abi}"
                     if flat["landlock"] else
                     "Landlock is Linux-only"
                     if family != "linux" else
                     "kernel exposes no Landlock ABI "
                     "(needs Linux >= 5.13 with Landlock enabled)"),
        "seccomp": ("seccomp-BPF denylist for " + arch
                    if flat["seccomp"] else
                    "seccomp-BPF here is Linux-only"
                    if family != "linux" else
                    f"no seccomp denylist table for arch {arch!r}"),
        "seatbelt": (f"sandbox-exec at {sandbox_exec}"
                     if flat["seatbelt"] else
                     "Seatbelt is macOS-only"
                     if family != "darwin" else
                     "sandbox-exec not found on PATH"),
        "job_object": ("kernel32 Job Object entry points present"
                       if flat["job_object"] else
                       "Job Objects are Windows-only"
                       if family != "win32" else
                       "kernel32 Job Object entry points missing"),
    }
    matrix = {}
    for mech in MECHANISMS:
        row = {}
        for fam in _PLATFORM_FAMILIES:
            if fam == family:
                row[fam] = {"available": bool(flat[mech]),
                            "reason": reasons_here[mech]}
            elif fam in _MECHANISM_PLATFORMS[mech]:
                row[fam] = {
                    "available": None,
                    "reason": f"{mech} exists on {fam}; not probed "
                              f"on this {family} host, detected "
                              f"at runtime there"}
            else:
                row[fam] = {
                    "available": False,
                    "reason": f"{mech} does not exist on {fam}"}
        matrix[mech] = row
    flat["matrix"] = matrix
    flat["reasons"] = reasons_here
    return flat


def sandbox_capabilities(refresh=False):
    """What this host can actually enforce, as flat booleans plus
    the mechanism x platform ``matrix`` (available/reason per
    cell).  Detection only; applying happens at spawn/in-child."""
    global _CAPS
    if _CAPS is not None and not refresh \
            and _PLATFORM_OVERRIDE is None:
        return dict(_CAPS)
    caps = _detect_capabilities(
        _platform_name(), platform.machine(), shutil.which,
        _has_resource(), _landlock_abi(), _seccomp_mode(),
        _job_object_probe() if _platform_family() == "win32"
        else False)
    if _PLATFORM_OVERRIDE is None:
        _CAPS = caps
    return dict(caps)


def _check_required(policy, caps=None):
    caps = caps or sandbox_capabilities()
    missing = [m for m in policy.required_mechanisms()
               if not caps.get(m)]
    if policy.mode == "required" and missing:
        reasons = caps.get("reasons") or {}
        detail = "; ".join(
            f"{m} ({reasons.get(m, 'unavailable on this host')})"
            for m in missing)
        raise SandboxError(
            "required sandbox mechanism unavailable: " + detail,
            code="sandbox_unavailable",
            hint="The tool was not executed. Run on a host with "
                 "the required mechanism, or explicitly relax the "
                 "policy (mode='auto' degrades with a report).")
    return missing


# -- macOS Seatbelt profile generation -----------------------------------
#
# Pure string generation from the policy: fully unit-testable on
# any host.  Only the sandbox-exec invocation is darwin-only.

def _sbpl_string(path):
    """Quote one path as an SBPL string literal, injection-safe.

    Backslash and double-quote are escaped, so a hostile path
    such as ``/tmp/x") (allow default) ("`` stays inside its
    string literal and cannot break out of the profile.  Control
    characters (including newline) and non-absolute paths are
    refused outright -- fail closed, never a mangled profile."""
    if not isinstance(path, str) or not path.startswith("/") \
            or _has_control_chars(path) \
            or len(path) > _MAX_PATH_CHARS:
        raise SandboxError(
            f"seatbelt path must be absolute and control-free: "
            f"{path!r}",
            code="bad_sandbox_policy",
            hint="Seatbelt subpath grants need absolute paths; "
                 "nothing was executed.")
    return '"' + path.replace("\\", "\\\\") \
                     .replace('"', '\\"') + '"'


def seatbelt_profile(policy, executable=None):
    """Deny-by-default SBPL profile for ``policy``.

    Filesystem: read+execute on declared read paths (plus the
    macOS system surface when ``include_system_paths``),
    read+write on declared write paths and the workdir, device
    nodes /dev/null etc.  Network: explicit ``(deny network*)``
    when ``deny_network``, else ``(allow network*)``.  Process:
    exec of ``executable`` only when given (else any exec --
    sandbox-exec must exec the target), fork only when the
    policy process budget allows more than the tool itself.
    Everything else falls to ``(deny default)``.  Deterministic:
    policy order preserved, duplicates dropped."""
    policy = SandboxPolicy.coerce(policy)
    lines = ["(version 1)", "(deny default)"]
    if executable is not None:
        lines.append("(allow process-exec (literal %s))"
                     % _sbpl_string(executable))
    else:
        lines.append("(allow process-exec)")
    if policy.processes > 1:
        lines.append("(allow process-fork)")
    else:
        lines.append("(deny process-fork)")
    lines.append("(allow signal (target self))")
    lines.append("(allow sysctl-read)")
    read = list(policy.read_paths)
    if policy.include_system_paths:
        read += list(_DARWIN_SYSTEM_READ)
    write = list(policy.write_paths)
    if policy.workdir:
        write.append(policy.workdir)
    seen = set()
    for path in read:
        if path in seen or path in write:
            continue
        seen.add(path)
        lines.append("(allow file-read* (subpath %s))"
                     % _sbpl_string(path))
    for path in write:
        if path in seen:
            continue
        seen.add(path)
        lines.append("(allow file-read* file-write* (subpath %s))"
                     % _sbpl_string(path))
    if policy.include_system_paths:
        for dev in _DARWIN_DEVICES:
            lines.append(
                "(allow file-read* file-write* (literal %s))"
                % _sbpl_string(dev))
    if policy.deny_network:
        lines.append("(deny network*)")
    else:
        lines.append("(allow network*)")
    return "\n".join(lines) + "\n"


def _seatbelt_wrap(cmd, policy, caps, extra_read_paths=()):
    """Wrap ``cmd`` in sandbox-exec when Seatbelt applies.
    Returns (cmd, applied, reason).  Pure given caps, so the
    decision logic is unit-tested on any host; only actually
    running the wrapped command needs macOS."""
    if not caps.get("seatbelt"):
        reason = (caps.get("reasons") or {}).get(
            "seatbelt", "seatbelt unavailable on this host")
        return cmd, False, reason
    effective = policy
    if extra_read_paths:
        merged = list(policy.read_paths) + [
            p for p in extra_read_paths
            if p not in policy.read_paths]
        effective = SandboxPolicy.from_dict(
            {**policy.to_dict(), "read_paths": merged})
    profile = seatbelt_profile(effective)
    return ([caps["sandbox_exec"], "-p", profile, *cmd], True,
            "sandbox-exec deny-by-default profile")


# -- Windows Job Object limits --------------------------------------------
#
# Struct construction is pure and unit-tested on any host; the
# ctypes kernel32 application path runs only on win32.

_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class _JobBasicLimitInfo(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount",
        "OtherOperationCount", "ReadTransferCount",
        "WriteTransferCount", "OtherTransferCount")]


class _JobExtendedLimitInfo(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JobBasicLimitInfo),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def job_object_limits(policy):
    """JOBOBJECT_EXTENDED_LIMIT_INFORMATION for ``policy``:
    active-process cap, per-process committed-memory cap,
    per-process user-time cap (100ns units), kill-on-job-close
    so the whole tree dies with the job handle.  Job Objects
    have no filesystem/network confinement -- that stays an
    honest gap on Windows (docs/SANDBOX.md)."""
    policy = SandboxPolicy.coerce(policy)
    info = _JobExtendedLimitInfo()
    basic = info.BasicLimitInformation
    basic.LimitFlags = (
        _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | _JOB_OBJECT_LIMIT_PROCESS_TIME
        | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
    basic.ActiveProcessLimit = policy.processes
    # LARGE_INTEGER in 100-nanosecond units.
    basic.PerProcessUserTimeLimit = \
        int(policy.cpu_seconds) * 10_000_000
    info.ProcessMemoryLimit = policy.memory_mb * 1024 * 1024
    return info


def _apply_job_object(proc, policy):
    """Create a job, set limits, assign ``proc``.  win32 only;
    returns the job handle (caller closes it after the process
    exits, which also kills any survivors).  Raises SandboxError
    on any failure -- the caller kills the process and fails
    closed rather than running unlimited."""
    if _platform_family() != "win32":
        raise SandboxError(
            "job_object mechanism is Windows-only "
            f"(this host: {_platform_name()})",
            code="sandbox_unavailable")
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise SandboxError("CreateJobObjectW failed",
                           code="sandbox_unavailable")
    try:
        info = job_object_limits(policy)
        if not kernel32.SetInformationJobObject(
                job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info)):
            raise SandboxError(
                "SetInformationJobObject failed",
                code="sandbox_unavailable")
        # proc._handle is the process HANDLE on Windows.
        if not kernel32.AssignProcessToJobObject(
                job, int(proc._handle)):  # noqa: SLF001
            raise SandboxError(
                "AssignProcessToJobObject failed",
                code="sandbox_unavailable")
    except BaseException:
        kernel32.CloseHandle(job)
        raise
    return job


def _close_job_object(job):
    try:
        ctypes.windll.kernel32.CloseHandle(job)  # type: ignore[attr-defined]
    except Exception:
        pass


# -- child-side application ----------------------------------------------

def _apply_rlimits(policy):
    import resource
    limits = [
        (resource.RLIMIT_CPU, policy.cpu_seconds),
        (resource.RLIMIT_AS, policy.memory_mb * 1024 * 1024),
        (resource.RLIMIT_FSIZE,
         policy.file_size_mb * 1024 * 1024),
        (resource.RLIMIT_NOFILE, policy.open_files),
        (resource.RLIMIT_CORE, 0),
    ]
    if hasattr(resource, "RLIMIT_NPROC"):
        limits.append((resource.RLIMIT_NPROC, policy.processes))
    for what, val in limits:
        soft, hard = resource.getrlimit(what)
        new_hard = val if hard == resource.RLIM_INFINITY \
            else min(hard, val)
        resource.setrlimit(what, (min(val, new_hard), new_hard))


def _prctl(option, arg2=0, arg3=0, arg4=0, arg5=0):
    libc = _libc()
    ctypes.set_errno(0)
    conv = lambda a: ctypes.c_long(a) if isinstance(a, int) else a
    r = libc.prctl(option, conv(arg2), conv(arg3), conv(arg4),
                   conv(arg5))
    if r != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"prctl({option}): {os.strerror(e)}")
    return r


# Landlock access rights (linux/landlock.h)
_LL_EXECUTE = 1 << 0
_LL_WRITE_FILE = 1 << 1
_LL_READ_FILE = 1 << 2
_LL_READ_DIR = 1 << 3
_LL_REMOVE_DIR = 1 << 4
_LL_REMOVE_FILE = 1 << 5
_LL_MAKE_CHAR = 1 << 6
_LL_MAKE_DIR = 1 << 7
_LL_MAKE_REG = 1 << 8
_LL_MAKE_SOCK = 1 << 9
_LL_MAKE_FIFO = 1 << 10
_LL_MAKE_BLOCK = 1 << 11
_LL_MAKE_SYM = 1 << 12
_LL_REFER = 1 << 13       # ABI 2
_LL_TRUNCATE = 1 << 14    # ABI 3
_LL_IOCTL_DEV = 1 << 15   # ABI 5
_LL_READ = _LL_EXECUTE | _LL_READ_FILE | _LL_READ_DIR
_LL_WRITE = (_LL_WRITE_FILE | _LL_REMOVE_DIR | _LL_REMOVE_FILE
             | _LL_MAKE_DIR | _LL_MAKE_REG | _LL_MAKE_SOCK
             | _LL_MAKE_FIFO | _LL_MAKE_SYM)


def _ll_handled_fs(abi):
    rights = (_LL_READ | _LL_WRITE | _LL_MAKE_CHAR | _LL_MAKE_BLOCK)
    if abi >= 2:
        rights |= _LL_REFER
    if abi >= 3:
        rights |= _LL_TRUNCATE
    if abi >= 5:
        rights |= _LL_IOCTL_DEV
    return rights


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64),
                ("parent_fd", ctypes.c_int32),
                ("_pad", ctypes.c_uint32)]


def _syscall(nr, *args):
    libc = _libc()
    ctypes.set_errno(0)
    conv = lambda a: ctypes.c_long(a) if isinstance(a, int) else a
    r = libc.syscall(nr, *[conv(a) for a in args])
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"syscall {nr}: {os.strerror(e)}")
    return r


def _apply_landlock(policy, abi):
    handled_fs = _ll_handled_fs(abi)
    handled_net = 0
    if policy.deny_network and abi >= 4:
        handled_net = (1 << 0) | (1 << 1)  # BIND_TCP | CONNECT_TCP
    attr = _RulesetAttr(handled_fs, handled_net, 0)
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    fd = _syscall(444, ctypes.byref(attr), size, 0)
    try:
        read = list(policy.read_paths)
        if policy.include_system_paths:
            read += [p for p in _SYSTEM_READ if os.path.exists(p)]
            # Interpreter prefix/stdlib (sitecustomize may symlink
            # into /etc/pythonX.Y): the wrapper interpreter must
            # keep working after restriction.
            import sysconfig
            for p in (sys.prefix, sys.base_prefix,
                      sysconfig.get_path("stdlib"),
                      sysconfig.get_path("platstdlib")):
                if p and os.path.exists(p):
                    read.append(p)
                    read.append(os.path.realpath(p))
            for mod in ("sitecustomize.py", "usercustomize.py"):
                cand = os.path.join(
                    sysconfig.get_path("stdlib") or "", mod)
                if os.path.exists(cand):
                    read.append(os.path.dirname(
                        os.path.realpath(cand)))
        rules = [(p, _LL_READ) for p in read]
        write_access = _LL_READ | _LL_WRITE
        if abi >= 2:
            write_access |= _LL_REFER
        if abi >= 3:
            write_access |= _LL_TRUNCATE
        rules += [(p, write_access) for p in policy.write_paths]
        if policy.workdir:
            rules.append((policy.workdir, write_access))
        for path, access in rules:
            try:
                pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue  # nonexistent grant grants nothing
            try:
                import stat as _stat
                if not _stat.S_ISDIR(os.fstat(pfd).st_mode):
                    access &= (_LL_EXECUTE | _LL_READ_FILE
                               | _LL_WRITE_FILE | _LL_TRUNCATE
                               | _LL_IOCTL_DEV)
                rule = _PathBeneathAttr(access & handled_fs, pfd, 0)
                _syscall(445, fd, 1, ctypes.byref(rule), 0)
            finally:
                os.close(pfd)
        _syscall(446, fd, 0)  # landlock_restrict_self
    finally:
        os.close(fd)


_SECCOMP_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_SECCOMP_DENY = {
    "x86_64": [165, 166, 101, 169, 246, 175, 313, 176, 155, 161,
               170, 171, 167, 168, 172, 173, 303, 298, 321, 250,
               248, 249, 272, 308],
    "aarch64": [40, 39, 117, 142, 104, 105, 273, 106, 41, 51,
                161, 162, 224, 225, 265, 241, 280, 219, 217, 218,
                97, 268],
}


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16),
                ("filter", ctypes.POINTER(_SockFilter))]


def _apply_seccomp():
    arch = platform.machine()
    if arch not in _SECCOMP_ARCH:
        raise OSError(errno.ENOTSUP, f"seccomp: unsupported {arch}")
    BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
    BPF_JMP, BPF_JEQ, BPF_K = 0x05, 0x10, 0x00
    BPF_RET = 0x06
    RET_ALLOW, RET_ERRNO, RET_KILL = 0x7FFF0000, 0x00050001, 0x80000000
    deny = _SECCOMP_DENY[arch]
    insns = [
        _SockFilter(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),  # arch
        _SockFilter(BPF_JMP | BPF_JEQ | BPF_K, 1, 0,
                    _SECCOMP_ARCH[arch]),
        _SockFilter(BPF_RET | BPF_K, 0, 0, RET_KILL),
        _SockFilter(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),  # nr
    ]
    for i, nr in enumerate(deny):
        # jump to errno return if equal; errno is after the list
        insns.append(_SockFilter(BPF_JMP | BPF_JEQ | BPF_K,
                                 len(deny) - i, 0, nr))
    insns.append(_SockFilter(BPF_RET | BPF_K, 0, 0, RET_ALLOW))
    insns.append(_SockFilter(BPF_RET | BPF_K, 0, 0, RET_ERRNO))
    arr = (_SockFilter * len(insns))(*insns)
    prog = _SockFprog(len(insns), arr)
    _prctl(22, 2, ctypes.addressof(prog))  # PR_SET_SECCOMP, FILTER


def apply_sandbox(policy):
    """Apply policy to *this* process.  Child-side only: this is
    irreversible.  Returns report of applied mechanisms; raises
    SandboxError (fail closed) in required mode."""
    policy = SandboxPolicy.coerce(policy)
    caps = sandbox_capabilities()
    _check_required(policy, caps)
    applied, skipped = [], {}
    if policy.mode == "off":
        return {"applied": [], "skipped": {}, "mode": "off"}
    # Order matters: rlimits, landlock (needs path opens), then
    # no_new_privs, then seccomp last (it restricts syscalls the
    # earlier steps use).
    steps = []
    if caps["rlimits"]:
        steps.append(("rlimits", lambda: _apply_rlimits(policy)))
    if caps["landlock"]:
        steps.append(("landlock",
                      lambda: _apply_landlock(
                          policy, caps["landlock_abi"])))
    if caps["no_new_privs"]:
        steps.append(("no_new_privs", lambda: _prctl(38, 1)))
    if caps["seccomp"]:
        steps.append(("seccomp", _apply_seccomp))
    reasons = caps.get("reasons") or {}
    for mech in _CHILD_MECHANISMS:
        if not caps.get(mech):
            skipped[mech] = reasons.get(
                mech, "unavailable on this host")
    for mech in _PARENT_MECHANISMS:
        # Not child-applied; run_sandboxed merges the real
        # applied/skipped outcome for these into its report.
        skipped[mech] = ("parent-side mechanism, applied by "
                         "run_sandboxed around spawn")
    for name, fn in steps:
        try:
            fn()
            applied.append(name)
        except Exception as e:
            if policy.mode == "required" \
                    and name in policy.required_mechanisms():
                raise SandboxError(
                    f"sandbox mechanism {name} failed: {e}",
                    code="sandbox_unavailable",
                    hint="The tool was not executed.") from e
            skipped[name] = f"{type(e).__name__}: {e}"
    return {"applied": applied, "skipped": skipped,
            "mode": policy.mode, "capabilities": caps}


# -- parent-side runner ----------------------------------------------------

def _validate_argv(argv):
    if isinstance(argv, (str, bytes)) or not argv:
        raise SandboxError("argv must be a non-empty list",
                           code="bad_sandbox_policy")
    argv = list(argv)
    if len(argv) > _MAX_ARGV or any(
            not isinstance(a, str) or len(a) > _MAX_ARG_CHARS
            or "\x00" in a for a in argv):
        raise SandboxError("argv out of bounds",
                           code="bad_sandbox_policy")
    return argv


def run_sandboxed(argv, policy=None, input_text=None, timeout=None):
    """Run argv under policy.  Returns {returncode, stdout, stderr,
    sandbox:{applied, skipped, mode}}.  Raises SandboxError for
    refusal/timeout/output-cap; nonzero exit is reported, not
    raised, so callers keep their own error semantics."""
    policy = SandboxPolicy.coerce(policy)
    argv = _validate_argv(argv)
    caps = sandbox_capabilities()
    _check_required(policy, caps)
    wall = policy.timeout if timeout is None else timeout
    if not isinstance(wall, (int, float)) \
            or isinstance(wall, bool) or not 0 < wall <= 3600:
        raise SandboxError("timeout out of bounds",
                           code="bad_sandbox_policy")
    tmpdir = None
    workdir = policy.workdir
    if workdir is None and policy.mode != "off":
        tmpdir = tempfile.mkdtemp(prefix="hum-sandbox-")
        workdir = tmpdir
        if not policy.write_paths:
            policy = SandboxPolicy.from_dict(
                {**policy.to_dict(), "workdir": workdir})
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "LANG": os.environ.get("LANG", "C.UTF-8"),
           "HOME": workdir or "/nonexistent",
           "TMPDIR": workdir or "/tmp"}
    env.update(policy.env)
    report_r = report_w = None
    report_file = None
    parent_applied, parent_skipped = [], {}
    if policy.mode == "off":
        cmd = argv
        report = {"applied": [], "skipped": {}, "mode": "off"}
    else:
        if _platform_family() == "win32":
            # pass_fds is POSIX-only; the wrapper reports via a
            # file in the (write-granted) workdir instead.
            fd, report_file = tempfile.mkstemp(
                prefix="hum-sandbox-report-", dir=workdir)
            os.close(fd)
            env["HUM_SANDBOX_REPORT_FILE"] = report_file
        else:
            report_r, report_w = os.pipe()
            os.set_inheritable(report_w, True)
            env["HUM_SANDBOX_REPORT_FD"] = str(report_w)
        env["HUM_SANDBOX_POLICY"] = json.dumps(policy.to_dict())
        here = os.path.dirname(os.path.abspath(__file__))
        env["PYTHONPATH"] = here + (
            os.pathsep + env["PYTHONPATH"]
            if env.get("PYTHONPATH") else "")
        cmd = [sys.executable, "-m", "hum_sandbox", "--exec", "--",
               *argv]
        # Parent-side mechanisms.  Seatbelt wraps the spawn;
        # Job Object assignment happens right after spawn below.
        try:
            cmd, applied, reason = _seatbelt_wrap(
                cmd, policy, caps,
                extra_read_paths=_interpreter_read_paths())
        except SandboxError:
            if policy.mode == "required" \
                    and "seatbelt" in policy.required_mechanisms():
                raise
            applied, reason = False, \
                "seatbelt profile could not be generated"
            cmd = [sys.executable, "-m", "hum_sandbox", "--exec",
                   "--", *argv]
        if applied:
            parent_applied.append("seatbelt")
        else:
            parent_skipped["seatbelt"] = reason
        if not caps.get("job_object"):
            parent_skipped["job_object"] = (
                caps.get("reasons") or {}).get(
                    "job_object",
                    "job_object unavailable on this host")
    job = None
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=workdir, env=env,
            start_new_session=_platform_family() != "win32",
            pass_fds=(report_w,) if report_w is not None else ())
    except OSError as e:
        for fd in (report_r, report_w):
            if fd is not None:
                os.close(fd)
        raise SandboxError(f"sandbox spawn failed: {e}",
                           code="sandbox_failed") from e
    if report_w is not None:
        os.close(report_w)
    if policy.mode != "off" and caps.get("job_object"):
        try:
            job = _apply_job_object(proc, policy)
            parent_applied.append("job_object")
        except SandboxError:
            _kill_group(proc)
            proc.wait()
            raise
    try:
        out, err, timed_out, too_large = _pump(
            proc, input_text, wall, policy.max_output_bytes)
    finally:
        if job is not None:
            # KILL_ON_JOB_CLOSE: closing also kills survivors.
            _close_job_object(job)
    if policy.mode != "off":
        if report_r is not None:
            report = _read_report(report_r)
            os.close(report_r)
        else:
            report = _read_report_file(report_file)
        if report is None:
            report = {"applied": [], "mode": policy.mode,
                      "skipped": {"wrapper": "no report"}}
            if policy.mode == "required" and not timed_out:
                raise SandboxError(
                    "sandbox wrapper produced no report; refusing "
                    "to trust the result",
                    code="sandbox_unavailable",
                    hint="The tool may not have executed under the "
                         "required sandbox.")
        # Merge parent-side outcomes over the child's
        # placeholders so auto mode reports exactly which
        # mechanisms were active.
        skipped = dict(report.get("skipped") or {})
        for mech in _PARENT_MECHANISMS:
            skipped.pop(mech, None)
        skipped.update(parent_skipped)
        report["skipped"] = skipped
        report["applied"] = list(report.get("applied") or []) \
            + parent_applied
    if timed_out:
        raise SandboxError(
            f"sandboxed command exceeded {wall}s and was killed",
            code="sandbox_timeout",
            hint="Raise the policy timeout or make the tool faster; "
                 "the process group was killed.")
    if too_large:
        raise SandboxError(
            "sandboxed command output exceeded "
            f"{policy.max_output_bytes} bytes and was killed",
            code="sandbox_output_too_large",
            hint="Raise max_output_bytes or make the tool quieter.")
    if tmpdir:
        _rmtree_quiet(tmpdir)
    return {"returncode": proc.returncode,
            "stdout": out.decode("utf-8", "replace"),
            "stderr": err.decode("utf-8", "replace"),
            "sandbox": report}


def _interpreter_read_paths():
    """Read grants the wrapper interpreter itself needs under a
    filesystem-confinement profile (Seatbelt; Landlock adds its
    own in-child)."""
    import sysconfig
    paths = []
    for p in (sys.prefix, sys.base_prefix,
              sysconfig.get_path("stdlib"),
              sysconfig.get_path("platstdlib"),
              os.path.dirname(os.path.abspath(__file__))):
        if p and os.path.isabs(p) and p not in paths:
            paths.append(p)
    return paths


def _rmtree_quiet(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def _read_report_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = f.read(262144)
        return json.loads(data) if data.strip() else None
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _read_report(fd):
    try:
        os.set_blocking(fd, False)
        data = b""
        while True:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                break
            if not chunk:
                break
            data += chunk
            if len(data) > 262144:
                break
        return json.loads(data.decode()) if data.strip() else None
    except Exception:
        return None


def _pump(proc, input_text, wall, cap):
    sel = selectors.DefaultSelector()
    bufs = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    for f in bufs:
        os.set_blocking(f.fileno(), False)
        sel.register(f, selectors.EVENT_READ)
    if input_text:
        try:
            proc.stdin.write(input_text.encode())
        except (BrokenPipeError, OSError):
            pass
    try:
        proc.stdin.close()
    except OSError:
        pass
    deadline = time.monotonic() + wall
    timed_out = too_large = False
    while sel.get_map():
        left = deadline - time.monotonic()
        if left <= 0:
            timed_out = True
            break
        for key, _ in sel.select(min(left, 0.5)):
            chunk = os.read(key.fileobj.fileno(), 65536)
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            bufs[key.fileobj] += chunk
            if len(bufs[key.fileobj]) > cap:
                too_large = True
        if too_large:
            break
    if timed_out or too_large:
        _kill_group(proc)
    proc.wait()
    sel.close()
    for f in (proc.stdout, proc.stderr):
        try:
            f.close()
        except OSError:
            pass
    return (bytes(bufs[proc.stdout][:cap]),
            bytes(bufs[proc.stderr][:cap]), timed_out, too_large)


def _kill_group(proc):
    if _platform_family() != "win32":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError,
                AttributeError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _child_main(argv):
    # Wrapper: apply policy, report, scrub, exec.  Never returns
    # on success.
    if len(argv) < 3 or argv[0] != "--exec" or argv[1] != "--":
        print("usage: hum_sandbox --exec -- argv...", file=sys.stderr)
        return 2
    target = argv[2:]
    try:
        policy = SandboxPolicy.from_dict(
            json.loads(os.environ.pop("HUM_SANDBOX_POLICY")))
    except Exception as e:
        print(f"hum-sandbox: bad policy: {e}", file=sys.stderr)
        return 126
    report_fd = os.environ.pop("HUM_SANDBOX_REPORT_FD", None)
    report_file = os.environ.pop("HUM_SANDBOX_REPORT_FILE", None)
    # PYTHONPATH was for finding this module; do not leak the
    # harness tree into the tool's import path.
    here = os.path.dirname(os.path.abspath(__file__))
    pp = [p for p in os.environ.get("PYTHONPATH", "").split(
        os.pathsep) if p and os.path.abspath(p) != here]
    if pp:
        os.environ["PYTHONPATH"] = os.pathsep.join(pp)
    else:
        os.environ.pop("PYTHONPATH", None)
    try:
        report = apply_sandbox(policy)
    except SandboxError as e:
        print(f"hum-sandbox: {e.code}: {e}", file=sys.stderr)
        return 126
    if report_fd is not None:
        try:
            os.write(int(report_fd), json.dumps(report).encode())
            os.close(int(report_fd))
        except OSError:
            pass
    if report_file is not None:
        try:
            with open(report_file, "w", encoding="utf-8") as f:
                f.write(json.dumps(report))
        except OSError:
            pass
    try:
        os.execvpe(target[0], target, os.environ)
    except OSError as e:
        print(f"hum-sandbox: exec {target[0]!r}: {e}",
              file=sys.stderr)
        return 127


if __name__ == "__main__":
    sys.exit(_child_main(sys.argv[1:]))
