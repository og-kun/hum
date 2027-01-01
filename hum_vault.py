"""hum-vault: recursive + simplex encryption governed by .hum.

Extends .hum itself (hum_crypto.seal_payload, X25519/HKDF/AES-256-CTR/
HMAC-SHA256 encrypt-then-MAC via OpenSSL). No invented cipher.

Recursive: the sealed vault blob is onion-wrapped, one .hum sealed
layer per node. Each layer's AAD binds the manifest hash + layer
index; any k layers peel the onion (threshold-true).
Simplex: ONE manifest describes everything; minimal surface, one
verb pair (seal/open), fail closed on any mismatch.

Threshold: the data key (DEK) is Shamir-split k-of-n over GF(256)
(standard Shamir secret sharing, not a cipher); each share is sealed
to one node with hum_crypto. Any k nodes recover; k-1 learn
nothing (information-theoretic for the split itself).
Passphrase layer: scrypt (stdlib, memory-hard; Argon2id preferred
when a vetted lib is present) -> HKDF -> AES-256-CTR + HMAC EtM,
same composition hum_crypto uses. Optional outer wrap.

Governance (.hum rules): manifest is data, registered recipients
only, owner approval token required to open (single-use, hash-bound
to manifest), hash-chained audit log, bare/unmanifested blobs refused.
Human yes/no stays in the OODA loop: no approval, no open. Ever.
"""
from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, subprocess, sys, time

try:
    from hum_crypto import EncryptionKeypair, seal_payload  # noqa: E402
except ImportError:  # package import
    from .hum_crypto import EncryptionKeypair, seal_payload  # noqa: E402

VERSION = 1
ALG = "hum-vault-v1:x25519-seal+shamir-gf256+scrypt-aes256ctr-hmac"


class VaultError(Exception):
    pass


# --- Shamir over GF(256), poly 0x11b (AES field), standard construction
_EXP = [0]*512; _LOG = [0]*256
_x = 1
for _i in range(255):
    _EXP[_i] = _x; _LOG[_x] = _i
    _x ^= (_x << 1)  # multiply by generator 0x03 (0x02 is not primitive)
    if _x & 0x100: _x ^= 0x11b
    _x &= 0xff
for _i in range(255, 512): _EXP[_i] = _EXP[_i-255]

def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]

def shamir_split(secret: bytes, k: int, n: int) -> list:
    if not (1 <= k <= n <= 255): raise VaultError("bad k/n")
    coeffs = [[secret[i]] + [secrets.randbelow(256) for _ in range(k-1)]
              for i in range(len(secret))]
    shares = []
    for x in range(1, n+1):
        y = bytes(sum((_mul(c[j], _EXP[(_LOG[x]*j) % 255]) if j else c[0])
                      for j in range(k)) % 256 if False else
                  _eval(c, x) for c in coeffs)
        shares.append((x, y))
    return shares

def _eval(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = _mul(acc, x) ^ c
    return acc

def shamir_join(shares: list) -> bytes:
    if len(shares) < 1: raise VaultError("no shares")
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs): raise VaultError("duplicate share x")
    out = bytearray(len(shares[0][1]))
    for i in range(len(out)):
        acc = 0
        for xi, yi in shares:
            num = den = 1
            for xj, _ in shares:
                if xj == xi: continue
                num = _mul(num, xj)
                den = _mul(den, xi ^ xj)
            acc ^= _mul(yi[i], _mul(num, _EXP[255 - _LOG[den]]))
        out[i] = acc
    return bytes(out)


# --- bulk data encryption: AES-256-CTR + HMAC EtM via openssl (as hum_crypto)
def _aes_ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    p = subprocess.run(["openssl", "enc", "-aes-256-ctr", "-K", key.hex(),
                        "-iv", iv.hex()], input=data, capture_output=True)
    if p.returncode != 0: raise VaultError("openssl aes failed")
    return p.stdout

def _hkdf(ikm, salt, info, length=64):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:length]

def _bulk_seal(dek: bytes, plaintext: bytes, aad: bytes) -> dict:
    keys = _hkdf(dek, hashlib.sha256(aad).digest(), b"hum-vault-data-v1")
    iv = secrets.token_bytes(16)
    ct = _aes_ctr(keys[:32], iv, plaintext)
    tag = hmac.new(keys[32:], aad + iv + ct, hashlib.sha256).digest()
    b = lambda x: base64.b64encode(x).decode()
    return {"iv": b(iv), "ct": b(ct), "tag": b(tag)}

def _bulk_open(dek: bytes, blob: dict, aad: bytes) -> bytes:
    d = lambda s: base64.b64decode(s, validate=True)
    iv, ct, tag = d(blob["iv"]), d(blob["ct"]), d(blob["tag"])
    keys = _hkdf(dek, hashlib.sha256(aad).digest(), b"hum-vault-data-v1")
    expect = hmac.new(keys[32:], aad + iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise VaultError("auth tag mismatch — fail closed")
    return _aes_ctr(keys[:32], iv, ct)


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def manifest_hash(manifest: dict) -> str:
    m = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    return hashlib.sha256(_canon(m)).hexdigest()


class AuditLog:
    """Hash-chained, append-only. Corrupt tail = fail closed."""
    def __init__(self, path=None):
        self.path, self.entries = path, []
        if path and os.path.exists(path):
            self.entries = [json.loads(l) for l in open(path) if l.strip()]
            self.verify()
    def verify(self):
        prev = "0"*64
        for e in self.entries:
            if e["prev"] != prev: raise VaultError("audit chain broken")
            body = {k: v for k, v in e.items() if k != "hash"}
            if hashlib.sha256(_canon(body)).hexdigest() != e["hash"]:
                raise VaultError("audit entry tampered")
            prev = e["hash"]
    def append(self, event: str, detail: dict):
        prev = self.entries[-1]["hash"] if self.entries else "0"*64
        e = {"ts": int(time.time()), "event": event, "detail": detail,
             "prev": prev}
        e["hash"] = hashlib.sha256(_canon(e)).hexdigest()
        self.entries.append(e)
        if self.path:
            with open(self.path, "a") as f: f.write(json.dumps(e) + "\n")
        return e


def seal_vault(plaintext: bytes, recipients: list, k: int,
               owner: str, passphrase: str = None,
               audit: AuditLog = None) -> dict:
    """recipients: list of hum_crypto public_records (registered only).
    Returns one simplex manifest dict. Any k recipients can open,
    with owner approval. Onion layers wrap the whole inner blob."""
    if not recipients or not (1 <= k <= len(recipients)):
        raise VaultError("need 1<=k<=recipients")
    dek = secrets.token_bytes(32)
    manifest = {"v": VERSION, "alg": ALG, "owner": owner,
                "created": int(time.time()), "k": k,
                "recipients": [r["name"] for r in recipients],
                "fingerprints": [r["fingerprint"] for r in recipients],
                "passphrase": bool(passphrase)}
    mh = manifest_hash(manifest)
    manifest["manifest_hash"] = mh
    aad = mh.encode()
    shares = shamir_split(dek, k, len(recipients))
    sealed_shares = []
    for (x, y), rec in zip(shares, recipients):
        sealed_shares.append({"x": x, "to": rec["name"],
                              "sealed": seal_payload(rec, y, aad=aad)})
    inner = {"manifest": manifest, "data": _bulk_seal(dek, plaintext, aad),
             "shares": sealed_shares}
    # Recursive onion, threshold-true: inner blob sealed under a random
    # onion key; that key is Shamir-split k-of-n, one sealed layer per
    # recipient. Any k layers peel it; losing n-k nodes is survivable.
    # (Serial onion wrapping would require all n keys and break k-of-n.)
    onion_key = secrets.token_bytes(32)
    wrapped = _bulk_seal(onion_key, _canon(inner), aad + b":onion")
    layers = [{"i": i, "x": x, "to": rec["name"],
               "sealed": seal_payload(rec, y,
                                      aad=aad + b":layer:" + str(i).encode())}
              for i, ((x, y), rec) in enumerate(
                  zip(shamir_split(onion_key, k, len(recipients)),
                      recipients))]
    vault = {"manifest": manifest, "onion": wrapped, "layers": layers}
    if passphrase:
        salt = secrets.token_bytes(16)
        key = hashlib.scrypt(passphrase.encode(), salt=salt,
                             n=2**15, r=8, p=1, dklen=32, maxmem=64*1024*1024)
        vault = {"manifest": manifest,
                 "passphrase_wrap": {"salt": base64.b64encode(salt).decode(),
                                     "kdf": "scrypt n=32768 r=8 p=1 "
                                            "(Argon2id preferred w/ lib)",
                                     "blob": _bulk_seal(key, _canon(vault), aad)}}
    if audit: audit.append("vault.seal", {"manifest_hash": mh, "k": k,
                                          "n": len(recipients)})
    return vault


def approval_token(manifest: dict, owner_secret: bytes) -> str:
    """Owner yes/no, bound to this exact manifest. Single-use is
    enforced by the audit log recording its hash on open."""
    return hmac.new(owner_secret, manifest["manifest_hash"].encode(),
                    hashlib.sha256).hexdigest()


def open_vault(vault: dict, keypairs: list, owner_secret: bytes,
               token: str, passphrase: str = None,
               audit: AuditLog = None) -> bytes:
    manifest = vault.get("manifest")
    if not manifest or manifest.get("v") != VERSION:
        raise VaultError("bare/unmanifested blob refused")
    if manifest_hash(manifest) != manifest.get("manifest_hash"):
        raise VaultError("manifest hash mismatch — fail closed")
    mh = manifest["manifest_hash"]; aad = mh.encode()
    # human OODA gate: owner approval, exact manifest, single-use
    if not hmac.compare_digest(token or "",
                               approval_token(manifest, owner_secret)):
        raise VaultError("owner approval missing/invalid — no open")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if audit and any(e["detail"].get("token_hash") == token_hash
                     for e in audit.entries):
        raise VaultError("approval already used — single-use")
    if "passphrase_wrap" in vault:
        if not passphrase: raise VaultError("passphrase required")
        w = vault["passphrase_wrap"]
        key = hashlib.scrypt(passphrase.encode(),
                             salt=base64.b64decode(w["salt"]),
                             n=2**15, r=8, p=1, dklen=32, maxmem=64*1024*1024)
        vault = json.loads(_bulk_open(key, w["blob"], aad))
    # peel onion with any k layers (threshold-true)
    by_name = {kp.name: kp for kp in keypairs}
    layer_shares = []
    for layer in vault["layers"]:
        kp = by_name.get(layer["to"])
        if kp is not None:
            layer_shares.append((layer["x"], kp.open(
                layer["sealed"],
                aad=aad + b":layer:" + str(layer["i"]).encode())))
    if len(layer_shares) < manifest["k"]:
        raise VaultError(f"onion threshold not met: "
                         f"{len(layer_shares)}/{manifest['k']}")
    onion_key = shamir_join(layer_shares[:manifest["k"]])
    blob = _bulk_open(onion_key, vault["onion"], aad + b":onion")
    inner = json.loads(blob)
    if inner["manifest"]["manifest_hash"] != mh:
        raise VaultError("inner manifest mismatch")
    shares = []
    for s in inner["shares"]:
        kp = by_name.get(s["to"])
        if kp is None: continue
        shares.append((s["x"], kp.open(s["sealed"], aad=aad)))
    if len(shares) < manifest["k"]:
        raise VaultError(f"threshold not met: {len(shares)}/{manifest['k']}")
    dek = shamir_join(shares[:manifest["k"]])
    pt = _bulk_open(dek, inner["data"], aad)
    if audit: audit.append("vault.open", {"manifest_hash": mh,
                                          "token_hash": token_hash,
                                          "shares_used": manifest["k"]})
    return pt
