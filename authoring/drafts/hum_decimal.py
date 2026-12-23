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
import re
from hum_binary_v2 import Decimal, Refuse

MODES = ("half_even", "half_up", "down", "floor", "ceil")
_LIT = re.compile(r"^(-?)(\d+)(?:\.(\d+))?(?:d(\d+)(?::([a-z_]+))?)?$")

def _canon(coeff, scale):
    if coeff == 0: return Decimal(0, 0)
    while scale > 0 and coeff % 10 == 0: coeff //= 10; scale -= 1
    if not -30 <= scale <= 30: raise Refuse("decimal_inexact: scale out of range")
    return Decimal(coeff, scale)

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
    if isinstance(text, float): raise Refuse("decimal_inexact: float input refused")
    m = _LIT.match(text.strip())
    if not m: raise Refuse(f"bad decimal literal {text!r}")
    sign, whole, frac, dscale, mode = m.groups()
    frac = frac or ""
    coeff = int(whole + frac) * (-1 if sign else 1); scale = len(frac)
    if dscale is not None:
        target = int(dscale)
        if scale > target and mode is None:
            raise Refuse("decimal_inexact: rounding mode required, e.g. d2:half_even")
        if mode is not None and mode not in MODES: raise Refuse(f"unknown rounding mode {mode}")
        coeff, scale = _round_to(coeff, scale, target, mode or "half_even")
    return _canon(coeff, scale)

def assign(value, target_scale, mode=None):
    """Fit an exact Decimal into a declared scale slot."""
    if value.scale <= target_scale: return _canon(value.coeff, value.scale)
    if mode is None: raise Refuse("decimal_inexact: explicit rounding mode required")
    c, s = _round_to(value.coeff, value.scale, target_scale, mode)
    return _canon(c, s)

def add(a, b):
    s = max(a.scale, b.scale)
    return _canon(a.coeff * 10 ** (s - a.scale) + b.coeff * 10 ** (s - b.scale), s)
def sub(a, b): return add(a, Decimal(-b.coeff, b.scale))
def mul(a, b):
    if a.scale + b.scale > 30: raise Refuse("decimal_inexact: mul scale > 30, round explicitly")
    return _canon(a.coeff * b.coeff, a.scale + b.scale)
def div(a, b, target_scale, mode):
    if b.coeff == 0: raise Refuse("decimal_inexact: divide by zero")
    # value = a.coeff*10^-a.scale / (b.coeff*10^-b.scale); want coeff at target
    num = a.coeff * 10 ** (b.scale + target_scale); den = b.coeff * 10 ** a.scale
    q, r = divmod(abs(num), abs(den)); sign = -1 if (num < 0) != (den < 0) else 1
    # reuse rounding on remainder by scaling trick: treat q with one guard digit
    guard_q, guard_r = divmod(abs(num) * 10, abs(den))
    c, s = _round_to(sign * guard_q, target_scale + 1, target_scale, mode) \
        if guard_r or True else (sign * q, target_scale)
    return _canon(c, s)
