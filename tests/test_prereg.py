import json

import numpy as np
import pytest

from cipherlab import prereg

SPEC = "# Study spec\n\nHypothesis: x predicts y.  \nTest: OLS, alpha = 0.05\t\n"


@pytest.fixture
def spec(tmp_path):
    p = tmp_path / "SPEC.md"
    p.write_bytes(SPEC.encode())
    return p


def test_commit_then_verify(spec):
    record = prereg.commit(spec)
    lock = json.loads((spec.parent / "SPEC.md.lock").read_text())
    assert lock == record
    assert set(record) == {
        "file", "sha256", "algo", "canonicalisation", "committed_utc", "cipherlab_version",
    }
    assert record["algo"] == "sha256" and record["canonicalisation"] == "lf+rstrip+eol/v2"
    assert prereg.verify(spec)


def test_refuses_overwrite_without_force(spec):
    prereg.commit(spec)
    with pytest.raises(FileExistsError):
        prereg.commit(spec)
    prereg.commit(spec, force=True)


def test_one_character_edit_fails(spec):
    prereg.commit(spec)
    spec.write_bytes(SPEC.replace("0.05", "0.10").encode())
    assert not prereg.verify(spec)


def test_crlf_cr_lf_and_trailing_whitespace_hash_the_same(tmp_path):
    lf = SPEC.encode()
    variants = {
        "lf": lf,
        "crlf": lf.replace(b"\n", b"\r\n"),
        "cr": lf.replace(b"\n", b"\r"),
        "stripped": b"\n".join(line.rstrip() for line in lf.split(b"\n")),
    }
    digests = set()
    for name, content in variants.items():
        p = tmp_path / f"{name}.md"
        p.write_bytes(content)
        digests.add(prereg.spec_digest(p))
    assert len(digests) == 1


def test_rng_determinism_and_label_independence(spec, tmp_path):
    a1 = prereg.seeded_rng(spec, "bootstrap").random(1000)
    a2 = prereg.seeded_rng(spec, "bootstrap").random(1000)
    b = prereg.seeded_rng(spec, "oos-split").random(1000)
    np.testing.assert_array_equal(a1, a2)
    assert not np.array_equal(a1, b)
    # Independence check: the two streams are uncorrelated (|r| < 4 / sqrt(n) is ~4 sigma).
    assert abs(np.corrcoef(a1, b)[0, 1]) < 4 / np.sqrt(1000)

    # Changing the spec changes every stream.
    other = tmp_path / "OTHER.md"
    other.write_bytes(SPEC.replace("x predicts y", "x predicts z").encode())
    for label in ("bootstrap", "oos-split"):
        assert not np.array_equal(
            prereg.seeded_rng(spec, label).random(10), prereg.seeded_rng(other, label).random(10)
        )


@pytest.mark.parametrize("n,frac", [(100, 0.2), (101, 0.3), (10, 0.0), (10, 1.0), (0, 0.5)])
def test_split_is_partition(spec, n, frac):
    train, test = prereg.seeded_split(spec, n, frac)
    assert len(test) == round(n * frac)
    assert len(train) + len(test) == n
    assert set(train).isdisjoint(test)
    assert sorted(set(train) | set(test)) == list(range(n))
    train2, test2 = prereg.seeded_split(spec, n, frac)
    np.testing.assert_array_equal(test, test2)


def test_cli(spec, capsys):
    assert prereg.main(["commit", str(spec)]) == 0
    assert prereg.main(["commit", str(spec)]) == 2
    assert prereg.main(["verify", str(spec)]) == 0
    spec.write_bytes(SPEC.replace("x", "X", 1).encode())
    assert prereg.main(["verify", str(spec)]) == 1
    err = capsys.readouterr().err
    assert "expected sha256:" in err and "actual sha256:" in err


def test_cli_missing_lock(spec):
    assert prereg.main(["verify", str(spec)]) == 2


def test_trailing_newlines_hash_the_same(tmp_path):
    digests = set()
    for i, content in enumerate([b"a", b"a\n", b"a\n\n\n", b"a\r\n\r\n", b"a  \n\t\n"]):
        p = tmp_path / f"s{i}.md"
        p.write_bytes(content)
        assert prereg.canonical_bytes(p) == b"a\n"
        digests.add(prereg.spec_digest(p))
    assert len(digests) == 1


def test_empty_file_stays_empty(tmp_path):
    p = tmp_path / "empty.md"
    p.write_bytes(b"")
    assert prereg.canonical_bytes(p) == b""
    p.write_bytes(b"\n\n  \n")
    assert prereg.canonical_bytes(p) == b""


def test_inner_blank_lines_are_kept(tmp_path):
    a, b = tmp_path / "a.md", tmp_path / "b.md"
    a.write_bytes(b"x\ny\n")
    b.write_bytes(b"x\n\ny\n")
    assert prereg.spec_digest(a) != prereg.spec_digest(b)


def test_content_edit_still_fails_after_eol_change(tmp_path):
    p = tmp_path / "SPEC.md"
    p.write_bytes(b"alpha = 0.05")
    prereg.commit(p)
    p.write_bytes(b"alpha = 0.05\n\n")  # only trailing newlines added: still verifies
    assert prereg.verify(p)
    p.write_bytes(b"alpha = 0.10\n")  # content edit: fails
    assert not prereg.verify(p)
