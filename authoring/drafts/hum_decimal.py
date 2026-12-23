"""Decimal source-syntax + rounding rule (draft).

RULE: no implicit rounding, ever. A source literal is exact or it is a
compile error. Rounding happens only where the author writes it:
    1.005d2:half_even   -> Decimal(100, 2)   (banker's, explicit)
    1.005d2:half_up     -> Decimal(101, 2)
    1.009d2:down        -> Decimal(100, 2)   (toward zero)
    -1.001d2:floor      -> Decimal(-101, 2)
    1.001d2:ceil        -> Decimal(101, 2)
Bare `1.005` is exact scale-3. Assigning it to a scale-2 slot without a
rounding clause is `decimal_inexact`. Floats are refused as input
(binary float cannot state a decimal exactly). Arithmetic: add/sub
exact; mul exact if result scale <= 30 else inexact-refuse; div always
requires explicit target scale + mode.
"""
import math
import re
from hum_binary_reconciled import Decimal, Refuse

def _check_decimal(v, what="decimal"):
    """Exact Decimal only: float/NaN/inf/bool fields refuse. There is
    no non-finite Decimal; a NaN must never compare its way past a
    guard or cap by being neither <= nor > the bound."""
    if not isinstance(v, Decimal):
        raise Refuse("decimal_inexact", f"{what} must be Decimal, "
                     f"got {type(v).__name__}")
    for field in (v.coeff, v.scale):
        if isinstance(field, bool) or not isinstance(field, int):
            raise Refuse("decimal_inexact", f"{what} fields must be "
                         "exact integers (no float/NaN/inf)")
    if not -30 <= v.scale <= 30:
        raise Refuse("decimal_inexact", "scale out of range")
    return v

def _check_scale(target, what="target scale"):
    if isinstance(target, bool) or not isinstance(target, int) \
            or not -30 <= target <= 30:
        raise Refuse("decimal_inexact", f"{what} must be int in -30..30")
    return target

MODES = ("half_even", "half_up", "down", "floor", "ceil")
_LIT = re.compile(r"^(-?)(\d+)(?:\.(\d+))?(?:d(\d+)(?::([a-z_]+))?)?$")

def _canon(coeff, scale):
    """Canonical: coeff not divisible by 10 (any scale sign), zero is
    (0,0). Decimal(100,-1)==1000 normalizes to Decimal(1,-3)."""
    if coeff == 0: return Decimal(0, 0)
    while coeff % 10 == 0: coeff //= 10; scale -= 1
    if not -30 <= scale <= 30: raise Refuse("decimal_inexact: scale out of range")
    return Decimal(coeff, scale)

def normalize(v):
    _check_decimal(v); return _canon(v.coeff, v.scale)

def _round_to(coeff, scale, target, mode):
    if scale <= target: return coeff * 10 ** (target - scale), target
    drop = scale - target; div = 10 ** drop
    q, r = divmod(abs(coeff), div); sign = -1 if coeff < 0 else 1
    if r == 0: return sign * q, target
    if mode == "down": inc = 0
    elif mode == "floor": inc = 1 if sign < 0 else 0
    elif mode == "ceil": inc = 1 if sign > 0 else 0
    elif mode == "half_up": inc = 1 if 2 * r >= div else 0
    elif mode == "half_even": inc = 1 if (2 * r > div or (2 * r == div and q % 2)) else 0
    else: raise Refuse(f"unknown rounding mode {mode}")
    return sign * (q + inc), target

def parse_literal(text):
    if isinstance(text, float) or not isinstance(text, str):
        raise Refuse("decimal_inexact: float/non-text input refused "
                     "(NaN/inf have no decimal spelling)")
    if len(text) > 64:
        raise Refuse("decimal_inexact: literal too long")
    m = _LIT.match(text.strip())
    if not m: raise Refuse(f"bad decimal literal {text!r}")
    sign, whole, frac, dscale, mode = m.groups()
    frac = frac or ""
    coeff = int(whole + frac) * (-1 if sign else 1); scale = len(frac)
    if dscale is not None:
        target = _check_scale(int(dscale), "d-scale")
        if scale > target and mode is None:
            raise Refuse("decimal_inexact: rounding mode required, e.g. d2:half_even")
        if mode is not None and mode not in MODES: raise Refuse(f"unknown rounding mode {mode}")
        coeff, scale = _round_to(coeff, scale, target, mode or "half_even")
    return _canon(coeff, scale)

def assign(value, target_scale, mode=None):
    """Fit an exact Decimal into a declared scale slot."""
    _check_decimal(value); _check_scale(target_scale)
    if value.scale <= target_scale: return _canon(value.coeff, value.scale)
    if mode is None: raise Refuse("decimal_inexact: explicit rounding mode required")
    c, s = _round_to(value.coeff, value.scale, target_scale, mode)
    return _canon(c, s)

def add(a, b):
    _check_decimal(a); _check_decimal(b)
    s = max(a.scale, b.scale)
    return _canon(a.coeff * 10 ** (s - a.scale) + b.coeff * 10 ** (s - b.scale), s)
def sub(a, b): return add(a, Decimal(-b.coeff, b.scale))
def mul(a, b):
    _check_decimal(a); _check_decimal(b)
    if a.scale + b.scale > 30: raise Refuse("decimal_inexact: mul scale > 30, round explicitly")
    return _canon(a.coeff * b.coeff, a.scale + b.scale)
def div(a, b, target_scale, mode):
    """Exact rational rounding: compare 2*remainder to the divisor.
    (A guard-digit shortcut misjudges half_even ties when digits
    beyond the guard are nonzero.)"""
    _check_decimal(a); _check_decimal(b); _check_scale(target_scale)
    if mode not in MODES: raise Refuse(f"unknown rounding mode {mode}")
    if b.coeff == 0: raise Refuse("decimal_inexact: divide by zero")
    # scaled value = num/den exactly, want integer coeff at target
    shift = b.scale + target_scale - a.scale
    num, den = a.coeff, b.coeff
    if shift >= 0: num *= 10 ** shift
    else: den *= 10 ** (-shift)
    sign = -1 if (num < 0) != (den < 0) else 1
    q, r = divmod(abs(num), abs(den))
    if r:
        if mode == "down": inc = 0
        elif mode == "floor": inc = 1 if sign < 0 else 0
        elif mode == "ceil": inc = 1 if sign > 0 else 0
        elif mode == "half_up": inc = 1 if 2 * r >= abs(den) else 0
        else: inc = 1 if (2 * r > abs(den)
                          or (2 * r == abs(den) and q % 2)) else 0
        q += inc
    return _canon(sign * q, target_scale)
