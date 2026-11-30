"""Pre-registration: commit to a study spec, verify it later, and derive seeds from it.

    prereg.commit("SPEC.md")   # writes SPEC.md.lock with the spec's SHA-256
    prereg.verify("SPEC.md")   # False if SPEC.md changed after the commit
    rng = prereg.seeded_rng("SPEC.md", "bootstrap")

The hash is taken over a canonical form of the file ("lf+rstrip+eol/v2"):
CRLF and CR line endings become LF, trailing whitespace is stripped from each
line, and any run of newlines at the end of the file is replaced by exactly
one LF (a file with no content stays empty). So the same spec hashes the same
on Windows and Mac, and whether an editor adds a final newline does not matter.

What the lock proves: the content of the spec. What it does not prove: when
the spec was written. See labs/01-hashing-commitments/README.md.

Learning code only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from os import PathLike
from pathlib import Path

import numpy as np

from cipherlab import __version__

CANONICALISATION = "lf+rstrip+eol/v2"
SEED_TAG = b"cipherlab/seed/v1"

StrPath = str | PathLike[str]


def canonical_bytes(path: StrPath) -> bytes:
    """Canonical spec bytes ("lf+rstrip+eol/v2").

    1. Convert CRLF and CR line endings to LF.
    2. Strip trailing whitespace from each line.
    3. Strip all trailing LFs, then append exactly one. If nothing is left
       (an empty file, or one of only whitespace and newlines), return b"".
    """
    raw = Path(path).read_bytes()
    text = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    body = b"\n".join(line.rstrip() for line in text.split(b"\n")).rstrip(b"\n")
    return body + b"\n" if body else b""


def spec_digest(path: StrPath) -> bytes:
    """Raw 32-byte SHA-256 of the canonical spec."""
    return hashlib.sha256(canonical_bytes(path)).digest()


def lock_path(path: StrPath) -> Path:
    p = Path(path)
    return p.with_name(p.name + ".lock")


def commit(path: StrPath, force: bool = False) -> dict:
    """Write ``<path>.lock`` recording the spec's canonical SHA-256 and return the record."""
    lock = lock_path(path)
    if lock.exists() and not force:
        raise FileExistsError(f"{lock} already exists; pass force=True to overwrite")
    record = {
        "file": Path(path).name,
        "sha256": spec_digest(path).hex(),
        "algo": "sha256",
        "canonicalisation": CANONICALISATION,
        "committed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cipherlab_version": __version__,
    }
    lock.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def check(path: StrPath) -> tuple[bool, str, str]:
    """Return ``(ok, expected_hex, actual_hex)`` comparing the spec with its lock."""
    record = json.loads(lock_path(path).read_text(encoding="utf-8"))
    if record.get("algo") != "sha256" or record.get("canonicalisation") != CANONICALISATION:
        raise ValueError(
            f"unsupported lock: algo={record.get('algo')!r}, "
            f"canonicalisation={record.get('canonicalisation')!r}"
        )
    expected = record["sha256"]
    actual = spec_digest(path).hex()
    return expected == actual, expected, actual


def verify(path: StrPath) -> bool:
    """True if the spec still matches its lock. Raises FileNotFoundError if there is no lock."""
    return check(path)[0]


def seeded_rng(path: StrPath, label: str) -> np.random.Generator:
    """A numpy Generator seeded from the spec's content and a label.

    seed = first 16 bytes of SHA256(b"cipherlab/seed/v1" || spec_sha256 || label), big-endian.

    The analyst cannot pick a convenient seed: it is fixed by the spec (the
    Fiat-Shamir idea). Different labels give independent streams; any edit
    to the spec changes every stream.
    """
    h = hashlib.sha256(SEED_TAG + spec_digest(path) + label.encode("utf-8")).digest()
    return np.random.default_rng(int.from_bytes(h[:16], "big"))


def seeded_split(
    path: StrPath, n: int, frac_test: float, label: str = "oos-split"
) -> tuple[np.ndarray, np.ndarray]:
    """Split ``range(n)`` into sorted ``(train_idx, test_idx)`` with ``round(n * frac_test)`` test items."""
    if n < 0:
        raise ValueError("n must be non-negative")
    if not 0.0 <= frac_test <= 1.0:
        raise ValueError("frac_test must be in [0, 1]")
    n_test = int(round(n * frac_test))
    perm = seeded_rng(path, label).permutation(n)
    return np.sort(perm[n_test:]), np.sort(perm[:n_test])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cipherlab-prereg", description="Commit to a study spec and verify it later."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_commit = sub.add_parser("commit", help="write SPEC.lock with the spec's SHA-256")
    p_commit.add_argument("spec")
    p_commit.add_argument("--force", action="store_true", help="overwrite an existing lock")
    p_verify = sub.add_parser("verify", help="check SPEC against SPEC.lock")
    p_verify.add_argument("spec")
    args = parser.parse_args(argv)

    if args.cmd == "commit":
        try:
            record = commit(args.spec, force=args.force)
        except FileExistsError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"committed {args.spec}: sha256 {record['sha256']} -> {lock_path(args.spec)}")
        return 0

    try:
        ok, expected, actual = check(args.spec)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if ok:
        print(f"OK: {args.spec} matches {lock_path(args.spec)} (sha256 {actual})")
        return 0
    print(
        f"MISMATCH: {args.spec} changed since it was committed.\n"
        f"  expected sha256: {expected}\n"
        f"  actual sha256:   {actual}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
