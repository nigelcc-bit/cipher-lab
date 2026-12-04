import hashlib
import random
import re
from pathlib import Path

import pytest

from cipherlab.btc.encoding import (
    b58check_decode,
    b58check_encode,
    bech32_decode,
    bech32_encode,
    hash160,
    hash256,
    ripemd160,
    segwit_decode,
    segwit_encode,
    witness_script,
)

V = Path(__file__).resolve().parent / "vectors"
SHA = {  # see vectors/README.md
    "bip173.mediawiki": "b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543",
    "bip350.mediawiki": "63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec",
    "bitcoin_core_crypto_tests.cpp": "6eefd34081d99a0ca68ce357a7eeef15864439a566b8563031c0df1fc2ffaa40",
}


def read(name: str) -> str:
    raw = (V / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA[name]
    return raw.decode("utf-8")


# ---------- vector parsing (no vector is typed by hand) ----------

_ITEM = re.compile(r"^\* (?:0x([0-9A-F]{2}) \+ )?<tt>([^<]*)</tt>(?: \+ 0x([0-9A-F]{2}))?(?::\s*(?:<tt>([0-9a-f]*)</tt>)?(.*))?")


def parse_lists(text: str) -> dict[str, list[tuple[str, str | None]]]:
    """Group the '* <tt>...</tt>' items in the Test vectors section by the sentence that introduces them."""
    start = text.index("Test vectors")
    groups: dict[str, list] = {}
    current = None
    for line in text[start:].splitlines():
        if line.startswith("The following"):
            low = line.lower()
            if "valid segwit" in low and "invalid" not in low:
                current = "valid_segwit"
            elif "invalid segwit" in low:
                current = "invalid_segwit"
            elif "not valid" in low:
                current = "invalid_strings"
            elif "valid" in low:
                current = "valid_strings"
            groups.setdefault(current, [])
            continue
        if line.startswith("==") and "Test vectors" not in line and groups:
            if "segregated witness" not in line and "Bech32m" not in line:
                break
        m = _ITEM.match(line)
        if m and current:
            pre, body, post, hexspk = m.group(1), m.group(2), m.group(3), m.group(4)
            s = (chr(int(pre, 16)) if pre else "") + body + (chr(int(post, 16)) if post else "")
            groups[current].append((s, hexspk))
    return groups


B173 = parse_lists(read("bip173.mediawiki"))
B350 = parse_lists(read("bip350.mediawiki"))


def test_vector_counts():
    assert [len(B173[k]) for k in ("valid_strings", "invalid_strings", "valid_segwit", "invalid_segwit")] == [7, 12, 6, 10]
    assert [len(B350[k]) for k in ("valid_strings", "invalid_strings", "valid_segwit", "invalid_segwit")] == [7, 14, 8, 15]


@pytest.mark.parametrize("bip,spec", [(B173, "bech32"), (B350, "bech32m")])
def test_valid_checksums(bip, spec):
    for s, _ in bip["valid_strings"]:
        hrp, data, got = bech32_decode(s)
        assert got == spec, s
        assert bech32_encode(hrp, data, spec) == s.lower()


@pytest.mark.parametrize("bip,spec", [(B173, "bech32"), (B350, "bech32m")])
def test_invalid_checksums(bip, spec):
    for s, _ in bip["invalid_strings"]:
        try:
            _, _, got = bech32_decode(s)
        except ValueError:
            continue
        assert got != spec, s  # decodes only under the other checksum variant


def test_valid_segwit_addresses_bip350():
    for addr, spk_hex in B350["valid_segwit"]:
        hrp = addr[:2].lower()
        version, program = segwit_decode(hrp, addr)
        assert witness_script(version, program).hex() == spk_hex, addr
        assert segwit_encode(hrp, version, program) == addr.lower()


def test_valid_segwit_addresses_bip173():
    """BIP-173's v0 vectors are still valid. Its v1+ vectors used Bech32, which BIP-350
    replaced with Bech32m ("amends BIP173 to use Bech32m for ... version 1 and later"):
    they decode to the stated script under BIP-173's own rules, and are rejected now."""
    from cipherlab.btc.encoding import convertbits

    v1plus = 0
    for addr, spk_hex in B173["valid_segwit"]:
        hrp = addr[:2].lower()
        _, data, spec = bech32_decode(addr)
        assert spec == "bech32"
        version, program = data[0], bytes(convertbits(data[1:], 5, 8, pad=False))
        assert witness_script(version, program).hex() == spk_hex, addr  # BIP-173 rules
        if version == 0:
            assert segwit_decode(hrp, addr) == (version, program)
        else:
            v1plus += 1
            with pytest.raises(ValueError):
                segwit_decode(hrp, addr)  # BIP-350 rules
    assert v1plus == 3


@pytest.mark.parametrize("bip", [B173, B350], ids=["bip173", "bip350"])
def test_invalid_segwit_addresses(bip):
    for addr, _ in bip["invalid_segwit"]:
        for hrp in ("bc", "tb"):
            with pytest.raises(ValueError):
                segwit_decode(hrp, addr)


# ---------- RIPEMD-160 ----------

def ripemd_vectors():
    text = read("bitcoin_core_crypto_tests.cpp")
    block = text[text.index("BOOST_AUTO_TEST_CASE(ripemd160_testvectors)"):]
    block = block[: block.index("BOOST_AUTO_TEST_CASE", 10)]
    out = [(m.group(1).encode(), m.group(2))
           for m in re.finditer(r'TestRIPEMD160\("((?:[^"\\]|\\.)*)",\s*"([0-9a-f]{40})"\)', block)]
    m = re.search(r"TestRIPEMD160\(std::string\((\d+), '(.)'\), \"([0-9a-f]{40})\"\)", block)
    out.append((m.group(2).encode() * int(m.group(1)), m.group(3)))
    return out


def test_ripemd160_bitcoin_core_vectors():
    vecs = ripemd_vectors()
    assert len(vecs) == 9  # the 10th uses LongTestString(), not parsed here
    for msg, digest in vecs:
        assert ripemd160(msg).hex() == digest


def test_ripemd160_against_hashlib():
    try:
        hashlib.new("ripemd160")
    except (ValueError, TypeError):
        pytest.skip("hashlib has no ripemd160 here")
    rng = random.Random(1)
    for n in list(range(0, 130)) + [rng.randrange(1000) for _ in range(200)]:
        data = rng.randbytes(n)
        assert ripemd160(data) == hashlib.new("ripemd160", data).digest()


# ---------- known values ----------

def test_known_private_key_one_addresses():
    from cipherlab.btc.address import p2pkh, p2wpkh
    from cipherlab.ec.curve import SECP256K1
    from cipherlab.ec.keys import encode_point

    G = SECP256K1.generator
    assert p2pkh(encode_point(G, compressed=False)) == "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
    assert p2pkh(encode_point(G)) == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    assert p2wpkh(encode_point(G)) == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def test_base58check_round_trip_and_errors():
    rng = random.Random(2)
    for _ in range(100):
        payload = b"\x00" * rng.randrange(3) + rng.randbytes(rng.randrange(1, 40))
        assert b58check_decode(b58check_encode(payload)) == payload
    good = b58check_encode(b"\x00" + bytes(20))
    assert good.startswith("1")
    bad = good[:-1] + ("2" if good[-1] != "2" else "3")
    with pytest.raises(ValueError):
        b58check_decode(bad)
    with pytest.raises(ValueError):
        b58check_decode("0OIl")


def test_hash_definitions():
    assert hash256(b"x") == hashlib.sha256(hashlib.sha256(b"x").digest()).digest()
    assert hash160(b"x") == ripemd160(hashlib.sha256(b"x").digest())
