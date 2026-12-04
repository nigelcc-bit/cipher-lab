"""scriptPubKey classifier and quantum-exposure rules.

``classify`` follows Bitcoin Core's ``Solver`` (src/script/solver.cpp at commit
2f3f6397bb92beccaccce16742f0574d1617fb3e) and returns the names of
``GetTxnOutputType`` in the same file. These are the ``type`` values in the
BigQuery ``crypto_bitcoin`` tables used by useless-data's study
crypto-archives/studies/11-2026-quantum-exposed-supply. Core also has
``anchor`` (pay-to-anchor, OP_1 <0x4e73>), checked before witness_unknown.

Exposure rules copy that study's PREREG.md "Measurement definitions":
- STRUCTURAL: script types that reveal a public key by design: ``pubkey``
  (P2PK), ``multisig`` (bare multisig), ``witness_v1_taproot``. Does not depend on time.
- OPERATIONAL: unspent outputs of any other type whose address had already
  appeared as a spent input at or before the as-of time (first spend =
  MIN(input block_timestamp) per address). Outputs with no address cannot be operational.
- NOT EXPOSED: every other unspent output.

Learning code only.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

# Opcodes used here (values from Bitcoin Core src/script/script.h).
OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x00, 0x4C, 0x4D, 0x4E
OP_1NEGATE, OP_RESERVED, OP_1, OP_16 = 0x4F, 0x50, 0x51, 0x60
OP_RETURN, OP_DUP, OP_EQUAL, OP_EQUALVERIFY = 0x6A, 0x76, 0x87, 0x88
OP_HASH160, OP_CHECKSIG, OP_CHECKMULTISIG = 0xA9, 0xAC, 0xAE
MAX_PUBKEYS_PER_MULTISIG = 20

TYPES = (
    "nonstandard", "pubkey", "pubkeyhash", "scripthash", "multisig", "nulldata", "anchor",
    "witness_v0_keyhash", "witness_v0_scripthash", "witness_v1_taproot", "witness_unknown",
)
STRUCTURAL_TYPES = frozenset({"pubkey", "multisig", "witness_v1_taproot"})


# ---------- script parsing (Core: GetScriptOp, CheckMinimalPush, CScriptNum) ----------


def _ops(script: bytes):
    """Yield (opcode, data) like Core's GetOp; yields (None, None) and stops on a truncated push."""
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        data = b""
        if op <= OP_PUSHDATA4:
            if op < OP_PUSHDATA1:
                size = op
            else:
                width = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}[op]
                if n - i < width:
                    yield None, None
                    return
                size = int.from_bytes(script[i : i + width], "little")
                i += width
            if n - i < size:
                yield None, None
                return
            data = script[i : i + size]
            i += size
        yield op, data


def _minimal_push(data: bytes, op: int) -> bool:
    if len(data) == 0:
        return op == OP_0
    if len(data) == 1 and 1 <= data[0] <= 16:
        return False
    if len(data) == 1 and data[0] == 0x81:
        return False
    if len(data) <= 75:
        return op == len(data)
    if len(data) <= 255:
        return op == OP_PUSHDATA1
    if len(data) <= 65535:
        return op == OP_PUSHDATA2
    return True


def _script_num_minimal(data: bytes) -> int | None:
    if len(data) > 4:
        return None
    if data and (data[-1] & 0x7F) == 0 and (len(data) == 1 or not data[-2] & 0x80):
        return None  # not minimally encoded
    if not data:
        return 0
    v = int.from_bytes(data, "little")
    if data[-1] & 0x80:
        return -(v & ~(0x80 << (8 * (len(data) - 1))))
    return v


def _script_number(op, data, lo: int, hi: int) -> int | None:
    if OP_1 <= op <= OP_16:
        count = op - OP_1 + 1
    elif op is not None and op <= OP_PUSHDATA4:
        if not _minimal_push(data, op):
            return None
        count = _script_num_minimal(data)
        if count is None:
            return None
    else:
        return None
    return count if lo <= count <= hi else None


def _valid_pubkey_size(data: bytes) -> bool:
    """CPubKey::ValidSize: 33 bytes with header 2/3, or 65 bytes with header 4/6/7."""
    if not data:
        return False
    need = 33 if data[0] in (2, 3) else 65 if data[0] in (4, 6, 7) else 0
    return need == len(data)


def _push_only(script: bytes) -> bool:
    for op, _ in _ops(script):
        if op is None or op > OP_16:
            return False
    return True


def _match_multisig(script: bytes) -> bool:
    if not script or script[-1] != OP_CHECKMULTISIG:
        return False
    ops = list(_ops(script))
    if not ops or ops[0][0] is None:
        return False
    req = _script_number(*ops[0], 1, MAX_PUBKEYS_PER_MULTISIG)
    if req is None:
        return False
    k = 1
    keys = 0
    while k < len(ops) and ops[k][0] is not None and _valid_pubkey_size(ops[k][1]):
        keys += 1
        k += 1
    if k >= len(ops) or ops[k][0] is None:
        return False
    num = _script_number(*ops[k], req, MAX_PUBKEYS_PER_MULTISIG)
    if num is None or num != keys:
        return False
    return k + 2 == len(ops)  # only OP_CHECKMULTISIG follows


# ---------- classifier ----------


def classify(script_pubkey: bytes) -> str:
    """Bitcoin Core's output type name for a scriptPubKey (Solver order)."""
    s = bytes(script_pubkey)
    # Pay-to-script-hash: OP_HASH160 0x14 <20> OP_EQUAL.
    if len(s) == 23 and s[0] == OP_HASH160 and s[1] == 0x14 and s[22] == OP_EQUAL:
        return "scripthash"
    # Witness program: OP_0 or OP_1..OP_16, then one push of 2 to 40 bytes filling the script.
    if 4 <= len(s) <= 42 and (s[0] == OP_0 or OP_1 <= s[0] <= OP_16) and s[1] + 2 == len(s):
        version = 0 if s[0] == OP_0 else s[0] - OP_1 + 1
        size = len(s) - 2
        if version == 0 and size == 20:
            return "witness_v0_keyhash"
        if version == 0 and size == 32:
            return "witness_v0_scripthash"
        if version == 1 and size == 32:
            return "witness_v1_taproot"
        if s == bytes([OP_1, 0x02, 0x4E, 0x73]):
            return "anchor"
        if version != 0:
            return "witness_unknown"
        return "nonstandard"
    # Data carrier: OP_RETURN followed by pushes only.
    if len(s) >= 1 and s[0] == OP_RETURN and _push_only(s[1:]):
        return "nulldata"
    # P2PK: <33 or 65-byte key> OP_CHECKSIG.
    for size in (65, 33):
        if len(s) == size + 2 and s[0] == size and s[-1] == OP_CHECKSIG:
            if _valid_pubkey_size(s[1 : size + 1]):
                return "pubkey"
    # P2PKH.
    if len(s) == 25 and s[0] == OP_DUP and s[1] == OP_HASH160 and s[2] == 20 and s[23] == OP_EQUALVERIFY and s[24] == OP_CHECKSIG:
        return "pubkeyhash"
    if _match_multisig(s):
        return "multisig"
    return "nonstandard"


def structural_exposure(script_type: str) -> bool:
    """True for script types that put a public key on-chain by design (the study's STRUCTURAL set)."""
    return script_type in STRUCTURAL_TYPES


# ---------- exposure (the study's definitions) ----------


def unspent_at(outputs: Iterable[Mapping], as_of) -> list[Mapping]:
    """The study's "unspent at m": created at or before m and not spent at or before m.

    Each output needs ``created`` and ``spent`` (None if never spent); times are
    any comparable values (e.g. UNIX seconds).
    """
    return [o for o in outputs if o["created"] <= as_of and (o.get("spent") is None or o["spent"] > as_of)]


def exposure(utxos: Iterable[Mapping], first_spend_time_by_address: Mapping, as_of) -> list[str]:
    """Label each unspent output ``structural``, ``operational`` or ``not_exposed``.

    Each output needs ``type`` (a ``classify`` name) and ``address`` (None or
    empty if it has none). ``first_spend_time_by_address`` maps an address to
    the time it first appeared as a spent input. Operational means a
    non-structural output whose address was first spent at or before
    ``as_of``; outputs with no address cannot be operational.
    """
    out = []
    for u in utxos:
        if structural_exposure(u["type"]):
            out.append("structural")
            continue
        addr = u.get("address")
        first = first_spend_time_by_address.get(addr) if addr else None
        out.append("operational" if first is not None and first <= as_of else "not_exposed")
    return out


def exposure_totals(utxos: list[Mapping], first_spend_time_by_address: Mapping, as_of) -> dict[str, float]:
    """Sum of ``value`` per exposure label, plus ``total`` and ``exposed_share``
    ((structural + operational) / total), as in the study."""
    labels = exposure(utxos, first_spend_time_by_address, as_of)
    tot = {"structural": 0, "operational": 0, "not_exposed": 0}
    for u, lab in zip(utxos, labels):
        tot[lab] += u["value"]
    total = sum(tot.values())
    tot["total"] = total
    tot["exposed_share"] = (tot["structural"] + tot["operational"]) / total if total else 0.0
    return tot
