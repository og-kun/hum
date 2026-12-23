"""Compat shim: draft registry moved to hum_error_registry so this
module no longer shadows the root hum_errors during unrestricted
test discovery. Re-exports the draft registry (explicit names only —
no import pollution) plus the root registry's public names when
available. The two registries are distinct taxonomies: REGISTRY /
lookup / code_for_id are the draft numeric registry;
ERROR_REGISTRY / ERROR_CODES / is_registered / describe /
is_retryable are the root descriptive registry.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT."""
import importlib.util as _ilu, pathlib as _pl
from hum_error_registry import (  # noqa: F401
    BY_ID, REGISTRY, Deadline, MonotonicClock, UnknownErrorCode,
    code_for_id, finite_number, lookup,
)
_root = _pl.Path(__file__).resolve().parents[2] / "hum_errors.py"
if _root.exists():
    _spec = _ilu.spec_from_file_location("_hum_root_errors", _root)
    _mod = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_mod)
    for _k in getattr(_mod, "__all__", ()):
        if _k not in globals():
            globals()[_k] = getattr(_mod, _k)
