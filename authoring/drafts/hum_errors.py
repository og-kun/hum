"""Compat shim: draft registry moved to hum_error_registry so this
module no longer shadows the root hum_errors during unrestricted
test discovery. Re-exports the draft registry plus root ERROR_CODES
when available. (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT."""
import importlib.util as _ilu, pathlib as _pl
from hum_error_registry import *  # noqa
from hum_error_registry import REGISTRY, lookup, code_for_id, MonotonicClock, Deadline  # noqa
_root = _pl.Path(__file__).resolve().parents[2] / "hum_errors.py"
if _root.exists():
    _spec = _ilu.spec_from_file_location("_hum_root_errors", _root)
    _mod = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_mod)
    for _k in dir(_mod):
        if not _k.startswith("_") and _k not in globals():
            globals()[_k] = getattr(_mod, _k)
