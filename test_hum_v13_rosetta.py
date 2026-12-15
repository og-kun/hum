"""Tests for the Rosetta archival format (v1.3, hum_rosetta.py).

Includes a stranger-decoder proof: ``stranger_decode`` below is an
independent implementation written from the rules stated in the
embedded primer (framing, hashes, manifest, parity). It imports
nothing from hum_rosetta's decoder -- only ``create_archive`` to
build fixtures. Honest scope: the test author read the primer, so
this proves the format is mechanically self-describing for framing,
checksum, and entry extraction; it does not prove a mind with no
English and no arithmetic could bootstrap. A second test builds
SHA-256 from the constants printed in the primer itself.
"""
import hashlib
import json
import random
import re
import unittest

import hum_rosetta as rosetta
from hum_rosetta import RosettaError


def section_body_offset(archive, name, copy=0, occurrence=None):
    """Offset of a section's body, found by scanning headers."""
    needle = f"name={name} copy={copy} ".encode()
    pos = 0
    seen = 0
    while True:
        idx = archive.find(needle, pos)
        assert idx >= 0, f"section {name} copy {copy} not found"
        if occurrence is None or seen == occurrence:
            return archive.index(b"\n", idx) + 1
        seen += 1
        pos = idx + 1


def flip(archive, offset):
    data = bytearray(archive)
    data[offset] ^= 0xFF
    return bytes(data)


def sample_entries():
    return [
        {"name": "manifest.hum", "kind": "manifest",
         "data": ".kun fetch_signal(channel: string) -> array\n"},
        {"name": "envelopes/call.json", "kind": "envelope",
         "data": b'{"hum":"0.2","from":"a","tool":"fetch_signal"}'},
        {"name": "bundles/b1.json", "kind": "bundle",
         "data": b'{"hum_bundle":"1"}'},
        {"name": "identity/record.json", "kind": "identity",
         "data": b'{"name":"a","fingerprint":"00"}'},
        {"name": "audit/log.jsonl", "kind": "audit",
         "data": b'{"event":"call"}\n{"event":"reply"}\n'},
        {"name": "blob.bin", "kind": "data",
         "data": bytes(range(256)) * 40},
    ]


# ---------------------------------------------------------------------------
# Stranger decoder: independent, driven by the primer's stated rules.
# Framing (primer section 5), SHA-256 via hashlib (the algorithm
# itself is proven separately from the primer's constants), manifest
# JSON (section 7), mirror + XOR parity repair (section 8).
# ---------------------------------------------------------------------------

def stranger_decode(archive):
    lines = archive.rstrip(b"\n").split(b"\n")
    trailer = re.match(
        rb"@@HUM-ROSETTA-END 1 length=(\d+) sha256=([0-9a-f]{64}) "
        rb"sections=(\d+)", lines[-1])
    assert trailer, "no trailer: truncated"
    sections = {}
    raw_sections = {}
    pos = 0
    header_re = re.compile(
        rb"@@HUM-ROSETTA-SECTION 1 name=([A-Za-z0-9._:/-]+) "
        rb"copy=([01]) length=(\d+) sha256=([0-9a-f]{64})\n")
    while True:
        match = header_re.search(archive, pos)
        if not match:
            break
        name = match.group(1).decode()
        length = int(match.group(3))
        body = archive[match.end():match.end() + length]
        footer = b"\n@@END-SECTION " + match.group(1) + b" " \
            + match.group(2) + b"\n"
        assert archive[match.end() + length:
                       match.end() + length + len(footer)] == footer
        raw_sections.setdefault(name, body)
        if hashlib.sha256(body).hexdigest() == match.group(4).decode():
            sections.setdefault(name, body)  # first good copy wins
        pos = match.end() + length + len(footer)
    manifest = json.loads(sections["manifest"])
    assert manifest["hum_rosetta"] == "1"
    primer = sections.get("primer-ascii")
    if primer is None:
        digits = b"".join(sections["primer-numeric"].split())
        primer = bytes(int(digits[i:i + 3])
                       for i in range(0, len(digits), 3))
    entries = {}
    payload = bytearray()
    damaged = []
    for entry in manifest["entries"]:
        body = sections.get("entry:" + entry["name"])
        if body is not None and len(body) == entry["size"] and \
                hashlib.sha256(body).hexdigest() == entry["sha256"]:
            entries[entry["name"]] = body
            payload += body
        else:
            damaged.append(entry)
            tentative = raw_sections.get("entry:" + entry["name"], b"")
            payload += tentative if len(tentative) == entry["size"] \
                else b"\x00" * entry["size"]
    if damaged:
        # One bad block at most: rebuild payload block by block.
        block_size = manifest["block_size"]
        blocks = []
        bad = []
        for i, digest in enumerate(manifest["block_sha256"]):
            chunk = bytes(payload[i * block_size:(i + 1) * block_size])
            # Re-harvest tentative bytes from raw sections.
            blocks.append(chunk.ljust(block_size, b"\x00"))
            if hashlib.sha256(blocks[i]).hexdigest() != digest:
                bad.append(i)
        assert len(bad) == 1, f"stranger: {len(bad)} bad blocks"
        parity = bytearray(sections["parity"])
        for i, block in enumerate(blocks):
            if i != bad[0]:
                for j in range(block_size):
                    parity[j] ^= block[j]
        blocks[bad[0]] = bytes(parity)
        assert hashlib.sha256(blocks[bad[0]]).hexdigest() == \
            manifest["block_sha256"][bad[0]]
        payload = b"".join(blocks)[:manifest["payload_size"]]
        offset = 0
        for entry in manifest["entries"]:
            entries[entry["name"]] = \
                payload[offset:offset + entry["size"]]
            offset += entry["size"]
    assert hashlib.sha256(bytes(payload)).hexdigest() == \
        manifest["payload_sha256"]
    return primer, manifest, entries


def sha256_from_primer(primer_text, data):
    """SHA-256 implemented from the algorithm and constants printed
    in the primer (section 6), nothing else."""
    def constants(label):
        line = next(l for l in primer_text.splitlines()
                    if l.startswith(label + " = "))
        return [int(w, 16) for w in line.split("=", 1)[1].split()]
    h = constants("H")
    k = constants("K")
    assert len(h) == 8 and len(k) == 64
    mask = 0xFFFFFFFF

    def rotr(x, n):
        return ((x >> n) | (x << (32 - n))) & mask

    padded = bytearray(data)
    bit_len = len(data) * 8
    padded.append(128)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded += bit_len.to_bytes(8, "big")
    for start in range(0, len(padded), 64):
        block = padded[start:start + 64]
        w = [int.from_bytes(block[i:i + 4], "big")
             for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) \
                ^ (w[i - 15] >> 3)
            s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) \
                ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ ((~e & mask) & g)
            t1 = (hh + s1 + ch + k[i] + w[i]) & mask
            s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & mask
            hh, g, f, e, d, c, b, a = \
                g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
        h = [(x + y) & mask for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return "".join(f"{word:08x}" for word in h)


class RosettaRoundTripTest(unittest.TestCase):
    def test_round_trip_all_kinds(self):
        archive = rosetta.create_archive(sample_entries())
        result = rosetta.read_archive(archive)
        self.assertTrue(result.intact, result.issues)
        self.assertEqual(result.entries["blob.bin"],
                         bytes(range(256)) * 40)
        self.assertEqual(result.entry_kinds["manifest.hum"], "manifest")
        self.assertEqual(result.manifest["hum_rosetta"], "1")
        self.assertTrue(result.manifest["migration_note"])
        self.assertEqual(rosetta.extract_entries(archive),
                         result.entries)

    def test_empty_and_mapping_forms(self):
        archive = rosetta.create_archive({})
        result = rosetta.read_archive(archive)
        self.assertTrue(result.intact, result.issues)
        self.assertEqual(result.entries, {})
        archive = rosetta.create_archive({"b.txt": "two", "a.txt": b"one"})
        self.assertEqual(rosetta.extract_entries(archive),
                         {"a.txt": b"one", "b.txt": b"two"})

    def test_determinism_and_order_independence(self):
        entries = sample_entries()
        first = rosetta.create_archive(entries)
        self.assertEqual(first, rosetta.create_archive(entries))
        self.assertEqual(first,
                         rosetta.create_archive(list(reversed(entries))))
        hinted = rosetta.create_archive(entries, creation_hint="day 1")
        self.assertNotEqual(first, hinted)
        self.assertEqual(hinted, rosetta.create_archive(
            entries, creation_hint="day 1"))
        self.assertEqual(rosetta.read_archive(hinted)
                         .manifest["creation_hint"], "day 1")

    def test_primer_redundancy_cross_check(self):
        archive = rosetta.create_archive({"a": b"1"})
        result = rosetta.read_archive(archive)
        self.assertEqual(result.primer,
                         rosetta.PRIMER_TEXT.encode("ascii"))
        numeric = rosetta.encode_primer_numeric(result.primer)
        self.assertEqual(rosetta.decode_primer_numeric(numeric),
                         result.primer)
        # Primer teaches the required layers, in order.
        for phrase in (b"COUNTING", b"BITS AND BYTES", b"ASCII",
                       b"FRAMING", b"SHA-256", b"JSON",
                       b"ERROR CORRECTION", b"HOW TO DECODE"):
            self.assertIn(phrase, result.primer)
        with self.assertRaises(RosettaError):
            rosetta.decode_primer_numeric(b"999")
        with self.assertRaises(RosettaError):
            rosetta.decode_primer_numeric(b"12a")

    def test_spec_and_examples_embedded(self):
        result = rosetta.read_archive(rosetta.create_archive({"a": b"1"}))
        for phrase in (b"CONSTITUTIONAL SPINE", b"ENVELOPES",
                       b"CANONICAL", b"ERROR CODES", b"BUNDLES",
                       b"unknown_tool", b"approval_required"):
            self.assertIn(phrase, result.spec)
        examples = result.examples
        for vector in examples["sha256"]:
            if "input_utf8" in vector:
                data = vector["input_utf8"].encode()
            else:
                data = bytes(vector["input_bytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(),
                             vector["hex"])
        canonical = examples["canonical_json"][1]
        self.assertEqual(
            hashlib.sha256(canonical["canonical_utf8"].encode())
            .hexdigest(), canonical["sha256_hex"])
        parity = examples["xor_parity"]
        blocks = [bytes.fromhex(h) for h in parity["blocks_hex"]]
        self.assertEqual(rosetta.xor_parity(b"".join(blocks), 4).hex(),
                         parity["parity_hex"])
        self.assertEqual(examples["primer_numeric"]["numeric"],
                         "072085077")

    def test_canonical_matches_hum(self):
        import hum
        value = {"b": [1, True, None], "a": {"x": "y"}}
        self.assertEqual(rosetta.canonical_json(value),
                         hum._canonical(value))


class RosettaRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.entries = sample_entries()
        self.archive = rosetta.create_archive(self.entries)
        self.expected = rosetta.extract_entries(self.archive)

    def test_primer_ascii_rot_rebuilt_from_numeric(self):
        offset = section_body_offset(self.archive, "primer-ascii") + 10
        result = rosetta.read_archive(flip(self.archive, offset))
        self.assertEqual(result.entries, self.expected)
        self.assertTrue(any("primer" in r for r in result.recovered))

    def test_primer_numeric_rot_rebuilt_from_ascii(self):
        offset = section_body_offset(self.archive, "primer-numeric") + 10
        result = rosetta.read_archive(flip(self.archive, offset))
        self.assertEqual(result.entries, self.expected)

    def test_spec_and_manifest_mirror_recovery(self):
        for name in ("spec-essentials", "manifest", "examples"):
            offset = section_body_offset(self.archive, name, 0) + 5
            result = rosetta.read_archive(flip(self.archive, offset))
            self.assertEqual(result.entries, self.expected, name)
            self.assertFalse(result.intact)

    def test_both_manifest_copies_lost_fails_closed(self):
        damaged = self.archive
        for copy in (0, 1):
            offset = section_body_offset(damaged, "manifest", copy) + 5
            damaged = flip(damaged, offset)
        with self.assertRaises(RosettaError) as ctx:
            rosetta.read_archive(damaged)
        self.assertEqual(ctx.exception.code, "unrecoverable_archive")

    def test_payload_block_repaired_from_parity(self):
        offset = section_body_offset(self.archive, "entry:blob.bin") + 10
        result = rosetta.read_archive(flip(self.archive, offset))
        self.assertEqual(result.entries, self.expected)
        self.assertTrue(any("parity" in r for r in result.recovered))

    def test_two_payload_blocks_beyond_redundancy(self):
        offset = section_body_offset(self.archive, "entry:blob.bin")
        damaged = flip(self.archive, offset + 10)
        damaged = flip(damaged, offset + 5000)
        with self.assertRaises(RosettaError) as ctx:
            rosetta.read_archive(damaged)
        self.assertEqual(ctx.exception.code, "unrecoverable_archive")

    def test_payload_plus_one_parity_copy_still_repairs(self):
        damaged = flip(self.archive,
                       section_body_offset(self.archive,
                                           "entry:blob.bin") + 10)
        damaged = flip(damaged,
                       section_body_offset(damaged, "parity", 0) + 3)
        result = rosetta.read_archive(damaged)
        self.assertEqual(result.entries, self.expected)

    def test_payload_plus_both_parity_copies_fails(self):
        damaged = flip(self.archive,
                       section_body_offset(self.archive,
                                           "entry:blob.bin") + 10)
        for copy in (0, 1):
            damaged = flip(damaged,
                           section_body_offset(damaged, "parity", copy) + 3)
        with self.assertRaises(RosettaError):
            rosetta.read_archive(damaged)

    def test_header_damage_recovers_from_mirror(self):
        # Corrupt the spec primary header line itself.
        idx = self.archive.find(b"name=spec-essentials copy=0")
        damaged = flip(self.archive, idx + 5)
        result = rosetta.read_archive(damaged)
        self.assertEqual(result.entries, self.expected)

    def test_truncation_fails_closed(self):
        for cut in (len(self.archive) // 2, len(self.archive) - 10,
                    100):
            with self.assertRaises(RosettaError) as ctx:
                rosetta.read_archive(self.archive[:cut])
            self.assertEqual(ctx.exception.code, "truncated_archive")
        with self.assertRaises(RosettaError):
            rosetta.read_archive(self.archive + b"garbage\n")

    def test_duplicate_trailer_loss_is_detected_and_recovered(self):
        trailer_len = len(self.archive.rstrip(b"\n").split(b"\n")[-1]) + 1
        result = rosetta.read_archive(self.archive[:-trailer_len])
        self.assertEqual(result.entries, self.expected)
        self.assertFalse(result.intact)
        self.assertTrue(any("trailer" in i for i in result.issues))

    def test_strict_mode_refuses_any_damage(self):
        offset = section_body_offset(self.archive, "spec-essentials") + 5
        with self.assertRaises(RosettaError) as ctx:
            rosetta.read_archive(flip(self.archive, offset),
                                 recover=False)
        self.assertEqual(ctx.exception.code, "corrupt_archive")
        self.assertTrue(rosetta.read_archive(self.archive,
                                             recover=False).intact)

    def test_verify_report(self):
        report = rosetta.verify_archive(self.archive)
        self.assertTrue(report["ok"] and report["intact"])
        damaged = flip(self.archive,
                       section_body_offset(self.archive, "parity") + 1)
        report = rosetta.verify_archive(damaged)
        self.assertTrue(report["ok"])
        self.assertFalse(report["intact"])
        report = rosetta.verify_archive(b"not an archive")
        self.assertFalse(report["ok"])
        self.assertEqual(report["error_code"], "truncated_archive")


class RosettaHostileTest(unittest.TestCase):
    def test_bad_entry_inputs(self):
        for entries in ({"../evil": b"x"}, {"/abs": b"x"},
                        {"a//b": b"x"}, {"": b"x"},
                        {"ok": 123}, [("dup", b"1"), ("dup", b"2")],
                        [{"name": "x", "kind": "nope", "data": b"1"}]):
            with self.assertRaises(RosettaError, msg=repr(entries)):
                rosetta.create_archive(entries)

    def test_caps(self):
        archive = rosetta.create_archive({"a": b"1"})
        old = rosetta.MAX_ARCHIVE_BYTES
        rosetta.MAX_ARCHIVE_BYTES = 100
        try:
            with self.assertRaises(RosettaError) as ctx:
                rosetta.read_archive(archive)
            self.assertEqual(ctx.exception.code, "archive_too_large")
        finally:
            rosetta.MAX_ARCHIVE_BYTES = old
        old = rosetta.MAX_ENTRY_BYTES
        rosetta.MAX_ENTRY_BYTES = 4
        try:
            with self.assertRaises(RosettaError):
                rosetta.create_archive({"a": b"12345"})
        finally:
            rosetta.MAX_ENTRY_BYTES = old

    def test_hostile_bytes_never_crash(self):
        rng = random.Random(20261214)
        for _ in range(50):
            data = bytes(rng.randrange(256)
                         for _ in range(rng.randrange(0, 5000)))
            with self.assertRaises(RosettaError):
                rosetta.read_archive(data)
        # A header declaring a huge length, and a flood of magics.
        evil = (b"@@HUM-ROSETTA-SECTION 1 name=manifest copy=0 "
                b"length=999999999 sha256=" + b"0" * 64 + b"\nshort\n"
                b"@@HUM-ROSETTA-END 1 length=1 sha256=" + b"0" * 64
                + b" sections=1\n" * 2)
        with self.assertRaises(RosettaError):
            rosetta.read_archive(evil)
        flood = b"@@HUM-ROSETTA-SECTION " * 9000 + \
            b"\n@@HUM-ROSETTA-END 1 length=1 sha256=" + b"0" * 64 + \
            b" sections=1\n"
        with self.assertRaises(RosettaError):
            rosetta.read_archive(flood * 2)

    def test_unknown_version_and_ambiguous_manifest(self):
        archive = rosetta.create_archive({"a": b"1"},
                                         creation_hint="aaaa")
        # Rewrite both manifest copies to format "2", fixing header
        # hashes, so only the version check can refuse it.
        damaged = archive
        for copy in (0, 1):
            start = section_body_offset(damaged, "manifest", copy)
            end = damaged.index(b"\n@@END-SECTION manifest", start)
            body = damaged[start:end].replace(
                b'"hum_rosetta":"1"', b'"hum_rosetta":"2"')
            header_start = damaged.rfind(b"@@HUM-ROSETTA-SECTION", 0,
                                         start)
            header = (f"@@HUM-ROSETTA-SECTION 1 name=manifest "
                      f"copy={copy} length={len(body)} "
                      f"sha256={hashlib.sha256(body).hexdigest()}\n"
                      ).encode()
            damaged = damaged[:header_start] + header + body \
                + damaged[end:]
        with self.assertRaises(RosettaError) as ctx:
            rosetta.read_archive(damaged)
        self.assertEqual(ctx.exception.code, "bad_rosetta_version")

    def test_ambiguous_manifest_copies_fail_closed(self):
        archive = rosetta.create_archive({"a": b"1"},
                                         creation_hint="aaaa")
        start = section_body_offset(archive, "manifest", 0)
        end = archive.index(b"\n@@END-SECTION manifest", start)
        body = archive[start:end].replace(b'"aaaa"', b'"bbbb"')
        header_start = archive.rfind(b"@@HUM-ROSETTA-SECTION", 0, start)
        header = (f"@@HUM-ROSETTA-SECTION 1 name=manifest copy=0 "
                  f"length={len(body)} "
                  f"sha256={hashlib.sha256(body).hexdigest()}\n"
                  ).encode()
        damaged = archive[:header_start] + header + body + archive[end:]
        with self.assertRaises(RosettaError) as ctx:
            rosetta.read_archive(damaged)
        self.assertEqual(ctx.exception.code, "ambiguous_archive")

    def test_random_mutations_never_return_wrong_data(self):
        archive = rosetta.create_archive(sample_entries())
        expected = rosetta.extract_entries(archive)
        rng = random.Random(99)
        for _ in range(200):
            offset = rng.randrange(len(archive))
            try:
                result = rosetta.read_archive(flip(archive, offset))
            except RosettaError:
                continue
            self.assertEqual(result.entries, expected,
                             f"wrong data after flip at {offset}")

    def test_random_truncations_never_return_wrong_data(self):
        archive = rosetta.create_archive(sample_entries())
        expected = rosetta.extract_entries(archive)
        rng = random.Random(7)
        for _ in range(100):
            cut = rng.randrange(len(archive))
            try:
                result = rosetta.read_archive(archive[:cut])
            except RosettaError:
                continue
            self.assertEqual(result.entries, expected)


class RosettaStrangerTest(unittest.TestCase):
    def test_stranger_decoder_extracts_entries(self):
        archive = rosetta.create_archive(sample_entries())
        primer, manifest, entries = stranger_decode(archive)
        self.assertEqual(entries, rosetta.extract_entries(archive))
        self.assertIn(b"HOW TO DECODE", primer)
        self.assertEqual(manifest["entries"][0]["name"],
                         "audit/log.jsonl")

    def test_stranger_decoder_repairs_payload_damage(self):
        entries = [{"name": "big.bin", "kind": "data",
                    "data": bytes(range(256)) * 40}]
        archive = rosetta.create_archive(entries)
        offset = section_body_offset(archive, "entry:big.bin") + 10
        _, _, stranger_entries = stranger_decode(flip(archive, offset))
        self.assertEqual(stranger_entries,
                         {"big.bin": bytes(range(256)) * 40})

    def test_sha256_rebuilt_from_primer_constants(self):
        archive = rosetta.create_archive({"a": b"1"})
        primer, _, _ = stranger_decode(archive)
        text = primer.decode("ascii")
        self.assertEqual(sha256_from_primer(text, b""),
                         hashlib.sha256(b"").hexdigest())
        self.assertEqual(sha256_from_primer(text, b"abc"),
                         hashlib.sha256(b"abc").hexdigest())
        data = bytes(range(256)) * 3
        self.assertEqual(sha256_from_primer(text, data),
                         hashlib.sha256(data).hexdigest())


class RosettaScaleTest(unittest.TestCase):
    def test_largeish_payload_round_trip_and_repair(self):
        payload = bytes((i * 31 + 7) % 256 for i in range(300_000))
        archive = rosetta.create_archive(
            [{"name": "big.bin", "kind": "data", "data": payload}])
        self.assertEqual(rosetta.extract_entries(archive),
                         {"big.bin": payload})
        offset = section_body_offset(archive, "entry:big.bin") + 12345
        self.assertEqual(
            rosetta.extract_entries(flip(archive, offset)),
            {"big.bin": payload})


if __name__ == "__main__":
    unittest.main()
