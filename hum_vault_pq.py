"""hum-vault post-quantum hybrid extension (v2).

ML-KEM-1024 (FIPS 203) + X25519 hybrid KEM, governed by .hum exactly
like v1: one manifest, registered recipients only, owner approval
single-use + manifest-bound, hash-chained audit, fail closed.

Why hybrid: harvest-now-decrypt-later. An adversary can record a v1
(X25519-only) vault today and decrypt it the day a cryptographically
relevant quantum computer exists. ML-KEM alone is young; X25519 alone
falls to Shor. Hybrid = secure if EITHER component holds.

Combiner (NIST SP 800-56C / IETF hybrid-KEM pattern): HKDF-SHA256
over ss_mlkem || ss_x25519, with both ciphertexts and both recipient
public keys bound into the KDF context, so neither leg can be
stripped, swapped, or downgraded without changing the derived key.

Vetted library only: pyca/cryptography exposing
hazmat.primitives.asymmetric.mlkem (tested 51.0.1). If it is absent,
every PQ operation FAILS CLOSED with an explicit error. There is no
silent fallback to X25519-only, ever — that fallback is exactly the
downgrade hole harvest-now-decrypt-later exploits. No invented PQ
math in this file.

Parameter choice: ML-KEM-1024, the CNSA 2.0 parameter set, not
768 — margin against accelerated cryptanalysis (including AI-
assisted attacks on classical EC such as X25519, and on lattice
assumptions). The X25519 leg is retained as defense-in-depth only;
security must not depend on it alone. Signatures are out of scope
for the vault format; where signatures are needed, ML-DSA-87
(CNSA 2.0) hybrid with Ed25519 is the documented direction, not
yet implemented here. No claim is made that any deployed algorithm
is broken; this is margin, not alarm.

Crypto-agility: manifest pins v + alg; reseal_vault() opens under
the old version (with owner approval) and re-seals under the new,
audit-chaining old manifest hash -> new manifest hash. Re-seal
BEFORE the old primitive falls; after it falls, recorded copies are
already lost and no re-seal can call them back.
"""
from __future__ import annotations
import base64, hashlib, json, secrets, sys, time

try:
    from hum_vault import (AuditLog, VaultError, _bulk_open, _bulk_seal,
                           _canon, _hkdf, approval_token, manifest_hash,
                           open_vault, seal_vault, shamir_join, shamir_split)
except ImportError:  # package import
    from .hum_vault import (AuditLog, VaultError, _bulk_open, _bulk_seal,
                            _canon, _hkdf, approval_token, manifest_hash,
                            open_vault, seal_vault, shamir_join, shamir_split)

VERSION = 2
ALG = ("hum-vault-v2:x25519+ml-kem-1024-hkdf-sha256"
       "+shamir-gf256+aes256ctr-hmac")

try:
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM1024PrivateKey, MLKEM1024PublicKey)
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey)
    PQ_AVAILABLE = True
    PQ_LIB = "pyca/cryptography mlkem"
except Exception:  # ImportError or build without ML-KEM
    PQ_AVAILABLE = False
    PQ_LIB = None


def _require_pq():
    if not PQ_AVAILABLE:
        raise VaultError(
            "post-quantum hybrid unavailable: vetted ML-KEM library "
            "(pyca/cryptography with hazmat mlkem) not installed — "
            "fail closed, no X25519-only downgrade")


def _b(x: bytes) -> str:
    return base64.b64encode(x).decode()

def _d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


class HybridKeypair:
    """One node identity, two legs: X25519 + ML-KEM-1024.
    Private keys never leave the node; public_record() is registered
    in the manifest like v1 records."""
    def __init__(self, name, x_priv, pq_priv):
        self.name, self._x, self._pq = name, x_priv, pq_priv

    @classmethod
    def generate(cls, name: str) -> "HybridKeypair":
        _require_pq()
        return cls(name, X25519PrivateKey.generate(),
                   MLKEM1024PrivateKey.generate())

    def public_record(self) -> dict:
        _require_pq()
        rec = {"name": self.name, "kind": "x25519+ml-kem-1024",
               "x25519_pub": _b(self._x.public_key().public_bytes(
                   _ser.Encoding.Raw, _ser.PublicFormat.Raw)),
               "mlkem1024_pub": _b(self._pq.public_key().public_bytes(
                   _ser.Encoding.Raw, _ser.PublicFormat.Raw))}
        rec["fingerprint"] = hashlib.sha256(_canon(rec)).hexdigest()
        return rec

    def open(self, sealed: dict, aad: bytes = b"") -> bytes:
        return hybrid_open(self, sealed, aad=aad)


def _check_hybrid_record(rec: dict) -> None:
    if not isinstance(rec, dict) or \
            rec.get("kind") != "x25519+ml-kem-1024":
        raise VaultError("not a registered hybrid recipient record — "
                         "refused (no downgrade to v1 record)")
    body = {k: v for k, v in rec.items() if k != "fingerprint"}
    if hashlib.sha256(_canon(body)).hexdigest() != rec.get("fingerprint"):
        raise VaultError("hybrid record fingerprint mismatch — fail closed")
    if len(_d(rec["x25519_pub"])) != 32 or \
            len(_d(rec["mlkem1024_pub"])) != 1568:
        raise VaultError("hybrid public key length invalid — fail closed")


def _combine(ss_pq, ss_x, ct_pq, eph_x_pub, rec, aad) -> bytes:
    ctx = (b"hum-vault-pq-hybrid-v1" + ct_pq + eph_x_pub
           + _d(rec["mlkem1024_pub"]) + _d(rec["x25519_pub"]) + aad)
    return _hkdf(ss_pq + ss_x, hashlib.sha256(ctx).digest(), ctx, 32)


def hybrid_seal(recipient_record: dict, plaintext: bytes,
                aad: bytes = b"") -> dict:
    """Seal to a hybrid recipient. Both legs mandatory."""
    _require_pq()
    _check_hybrid_record(recipient_record)
    pq_pub = MLKEM1024PublicKey.from_public_bytes(
        _d(recipient_record["mlkem1024_pub"]))
    ss_pq, ct_pq = pq_pub.encapsulate()
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(
        _ser.Encoding.Raw, _ser.PublicFormat.Raw)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(
        _d(recipient_record["x25519_pub"])))
    key = _combine(ss_pq, ss_x, ct_pq, eph_pub, recipient_record, aad)
    return {"kind": "hum-hybrid-sealed-v1", "to": recipient_record["name"],
            "fingerprint": recipient_record["fingerprint"],
            "mlkem1024_ct": _b(ct_pq), "x25519_eph_pub": _b(eph_pub),
            "blob": _bulk_seal(key, plaintext, aad)}


def hybrid_open(keypair: HybridKeypair, sealed: dict,
                aad: bytes = b"") -> bytes:
    _require_pq()
    if not isinstance(sealed, dict) or \
            sealed.get("kind") != "hum-hybrid-sealed-v1":
        raise VaultError("not a hybrid sealed blob — refused")
    rec = keypair.public_record()
    if sealed.get("fingerprint") != rec["fingerprint"]:
        raise VaultError("sealed to a different hybrid identity — refused")
    ct_pq, eph_pub = _d(sealed["mlkem1024_ct"]), _d(sealed["x25519_eph_pub"])
    if len(ct_pq) != 1568 or len(eph_pub) != 32:
        raise VaultError("hybrid ciphertext length invalid — fail closed")
    ss_pq = keypair._pq.decapsulate(ct_pq)  # implicit rejection inside
    ss_x = keypair._x.exchange(
        X25519PublicKey.from_public_bytes(eph_pub))
    key = _combine(ss_pq, ss_x, ct_pq, eph_pub, rec, aad)
    return _bulk_open(key, sealed["blob"], aad)  # tag check = fail closed


# --- vault v2: same recursive onion + Shamir threshold as v1,
# every share/layer hybrid-sealed instead of X25519-only.
def seal_vault_pq(plaintext: bytes, recipients: list, k: int,
                  owner: str, audit: AuditLog = None) -> dict:
    _require_pq()
    if not recipients or not (1 <= k <= len(recipients)):
        raise VaultError("need 1<=k<=recipients")
    for r in recipients:
        _check_hybrid_record(r)
    dek = secrets.token_bytes(32)
    manifest = {"v": VERSION, "alg": ALG, "owner": owner,
                "created": int(time.time()), "k": k,
                "recipients": [r["name"] for r in recipients],
                "fingerprints": [r["fingerprint"] for r in recipients],
                "pq": "x25519+ml-kem-1024", "downgrade": "refused"}
    mh = manifest_hash(manifest)
    manifest["manifest_hash"] = mh
    aad = mh.encode()
    shares = shamir_split(dek, k, len(recipients))
    sealed_shares = [{"x": x, "to": rec["name"],
                      "sealed": hybrid_seal(rec, y, aad=aad)}
                     for (x, y), rec in zip(shares, recipients)]
    inner = {"manifest": manifest, "data": _bulk_seal(dek, plaintext, aad),
             "shares": sealed_shares}
    onion_key = secrets.token_bytes(32)
    wrapped = _bulk_seal(onion_key, _canon(inner), aad + b":onion")
    layers = [{"i": i, "x": x, "to": rec["name"],
               "sealed": hybrid_seal(rec, y,
                                     aad=aad + b":layer:" + str(i).encode())}
              for i, ((x, y), rec) in enumerate(
                  zip(shamir_split(onion_key, k, len(recipients)),
                      recipients))]
    vault = {"manifest": manifest, "onion": wrapped, "layers": layers}
    if audit:
        audit.append("vault.seal", {"manifest_hash": mh, "k": k,
                                    "n": len(recipients), "v": VERSION})
    return vault


def open_vault_pq(vault: dict, keypairs: list, owner_secret: bytes,
                  token: str, audit: AuditLog = None) -> bytes:
    _require_pq()
    manifest = vault.get("manifest") if isinstance(vault, dict) else None
    if not manifest or manifest.get("v") != VERSION:
        raise VaultError("not a v2 PQ vault — refused (use open_vault "
                         "for v1, then reseal_vault to upgrade)")
    if manifest_hash(manifest) != manifest.get("manifest_hash"):
        raise VaultError("manifest hash mismatch — fail closed")
    mh = manifest["manifest_hash"]; aad = mh.encode()
    if not secrets.compare_digest(
            token or "", approval_token(manifest, owner_secret)):
        raise VaultError("owner approval missing/invalid — no open")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if audit and any(e["detail"].get("token_hash") == token_hash
                     for e in audit.entries):
        raise VaultError("approval already used — single-use")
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
        if kp is not None:
            shares.append((s["x"], kp.open(s["sealed"], aad=aad)))
    if len(shares) < manifest["k"]:
        raise VaultError(f"threshold not met: {len(shares)}/{manifest['k']}")
    dek = shamir_join(shares[:manifest["k"]])
    pt = _bulk_open(dek, inner["data"], aad)
    if audit:
        audit.append("vault.open", {"manifest_hash": mh,
                                    "token_hash": token_hash,
                                    "shares_used": manifest["k"],
                                    "v": VERSION})
    return pt


def reseal_vault(vault: dict, *, old_keypairs: list,
                 owner_secret: bytes, token: str,
                 new_recipients: list, k: int, owner: str,
                 passphrase: str = None,
                 audit: AuditLog = None) -> dict:
    """Crypto-agility path: v1 (X25519-only) -> v2 (PQ hybrid).
    Opens under old rules with owner approval, re-seals under new,
    audit-chains old manifest hash -> new manifest hash. Plaintext
    exists only in this process's memory during the re-seal."""
    _require_pq()
    old_mh = vault["manifest"]["manifest_hash"]
    pt = open_vault(vault, old_keypairs, owner_secret, token,
                    passphrase=passphrase, audit=audit)
    new_vault = seal_vault_pq(pt, new_recipients, k, owner=owner,
                              audit=audit)
    if audit:
        audit.append("vault.reseal",
                     {"from_manifest_hash": old_mh, "from_v": 1,
                      "to_manifest_hash":
                          new_vault["manifest"]["manifest_hash"],
                      "to_v": VERSION, "reason": "pq-hybrid-upgrade"})
    return new_vault
