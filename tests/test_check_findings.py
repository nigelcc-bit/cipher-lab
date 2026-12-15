"""Tests for scripts/check_findings.py (good file passes; each defect fails).

Copied from nigelcc-bit/useless-data tests/test_check_findings.py and adapted
to cipher-lab: labs/<NN-name> sections, cl- ids, owner fx-117, region global,
a fixed topic list, and the optional caveat field.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_findings", ROOT / "scripts" / "check_findings.py")
cf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cf)

TODAY = dt.date(2026, 11, 30)

FINDING = """\
- id: {fid}
  study: labs/{lab}
  type: quant
  region: {region}
  topic: {topic}
  hypothesis: The hash mixes its input well.
  verdict: {verdict}
  finding: {finding_text}
  key_stats:
    - "{stat}"
  confidence: null
  numbers:
    - "{number}"
  source_file: labs/{lab}/README.md
  run_date: 2026-11-30
  valid_until: {valid_until}
  owner: {owner}
  links_to: []
  people: []
{extra}"""


def section(lab: str, findings: str, status: str = "complete") -> str:
    return (
        f"## labs/{lab}\n\n"
        f"Status: {status} | Run: 2026-11-30 | Source: labs/{lab}/README.md\n\n"
        f"```yaml\n{findings}```\n\n"
    )


def finding(lab="01-alpha", fid="cl-alpha-one", number="mean 128.11", verdict="supported",
            valid_until="null", owner="fx-117", region="global", topic="hashing",
            finding_text="One flipped input bit changed 128.11 output bits on average.",
            stat="mean bits changed 128.11", extra=""):
    return FINDING.format(lab=lab, fid=fid, number=number, verdict=verdict,
                          valid_until=valid_until, owner=owner, region=region, topic=topic,
                          finding_text=finding_text, stat=stat, extra=extra)


def make_repo(tmp_path: Path, body: str, labs=("01-alpha",)) -> Path:
    for name in labs:
        d = tmp_path / "labs" / name
        (d / "out").mkdir(parents=True)
        (d / "README.md").write_text(
            "# Lab\n\n## Results\n\nObserved mean 128.11, sd 8.10 (n = 10,000).\n\n"
            "## What it cannot do\n\n- A hash does not hide a low-entropy input.\n",
            encoding="utf-8",
        )
        (d / "out" / "results.json").write_text('{"mean": 128.1078}\n', encoding="utf-8")
    setup = tmp_path / "labs" / "00-setup"
    setup.mkdir(parents=True)
    (setup / "README.md").write_text("# Setup\n\n## Results\n\nnone\n", encoding="utf-8")
    (tmp_path / "FINDINGS.md").write_text(
        "# Findings: test\n\nLast updated: 2026-11-30\n\n"
        "Nothing here is a trading recommendation.\n\n" + body,
        encoding="utf-8",
    )
    return tmp_path


def run(root: Path, today: dt.date = TODAY):
    return cf.check(root, today)


# ---- tests carried over from useless-data -------------------------------------------------

def test_good_file_passes(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()))
    errors, warnings = run(root)
    assert errors == []
    assert warnings == []
    assert cf.main(["--root", str(root), "--today", "2026-11-30"]) == 0


def test_repo_findings_file_passes():
    errors, _ = run(ROOT)
    assert errors == []


def test_missing_number_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(
        number="mean 130.00", finding_text="Bits changed averaged 130.00.", stat="mean 130.00")))
    errors, _ = run(root)
    assert any("not found verbatim" in e for e in errors)
    assert cf.main(["--root", str(root)]) == 1


def test_rounded_number_fails(tmp_path):
    # results.json holds 128.1078; quoting it rounded as 128.11 against that file is caught
    f = finding(number="128.11").replace(
        "source_file: labs/01-alpha/README.md", "source_file: labs/01-alpha/out/results.json")
    root = make_repo(tmp_path, section("01-alpha", f))
    errors, _ = run(root)
    assert any("not found verbatim" in e for e in errors)


def test_duplicate_id_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding() + finding()))
    errors, _ = run(root)
    assert any("duplicate id" in e for e in errors)


def test_duplicate_section_fails(tmp_path):
    body = section("01-alpha", finding()) + section("01-alpha", finding(fid="cl-alpha-two"))
    root = make_repo(tmp_path, body)
    errors, _ = run(root)
    assert any("duplicate section" in e for e in errors)


def test_missing_section_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()), labs=("01-alpha", "02-beta"))
    errors, _ = run(root)
    assert any("02-beta" in e and "no section" in e for e in errors)


def test_readme_results_section_requires_findings(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()))
    d = root / "labs" / "03-gamma"
    d.mkdir()
    (d / "README.md").write_text("# Gamma\n\n## Results\n\n- something\n", encoding="utf-8")
    errors, _ = run(root)
    assert any("03-gamma" in e for e in errors)


def test_unfinished_lab_is_not_required(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()))
    d = root / "labs" / "04-delta"
    d.mkdir()
    (d / "README.md").write_text("# Delta\n\nPlanned.\n", encoding="utf-8")
    errors, _ = run(root)
    assert not any("04-delta" in e for e in errors)


def test_setup_lab_is_skipped(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()))
    errors, _ = run(root)
    assert not any("00-setup" in e for e in errors)


def test_missing_field_fails(tmp_path):
    bad = finding().replace("  people: []\n", "")
    root = make_repo(tmp_path, section("01-alpha", bad))
    errors, _ = run(root)
    assert any("missing field" in e and "people" in e for e in errors)


def test_invalid_enum_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(verdict="proven")))
    errors, _ = run(root)
    assert any("verdict" in e for e in errors)


def test_unparseable_yaml_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", "- id: [unclosed\n"))
    errors, _ = run(root)
    assert any("does not parse" in e for e in errors)


def test_unknown_link_fails_but_ud_and_fw_ids_allowed(tmp_path):
    bad = finding().replace("links_to: []", "links_to: [cl-nope, fw-fomc-dec-2026, ud-quantum-exposed-share]")
    root = make_repo(tmp_path, section("01-alpha", bad))
    errors, _ = run(root)
    assert any("'cl-nope'" in e for e in errors)
    assert not any("fw-fomc-dec-2026" in e for e in errors)
    assert not any("ud-quantum-exposed-share" in e for e in errors)


def test_past_valid_until_warns_only(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(valid_until="2026-11-01")))
    errors, warnings = run(root)
    assert errors == []
    assert any("in the past" in w for w in warnings)
    assert cf.main(["--root", str(root), "--today", "2026-11-30"]) == 0


def test_missing_disclaimer_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding()))
    p = root / "FINDINGS.md"
    p.write_text(p.read_text().replace("Nothing here is a trading recommendation.", ""))
    errors, _ = run(root)
    assert any("trading recommendation" in e for e in errors)


@pytest.mark.parametrize("words", [31, 40])
def test_long_finding_fails(tmp_path, words):
    root = make_repo(tmp_path, section("01-alpha", finding(finding_text=" ".join(["word"] * words))))
    errors, _ = run(root)
    assert any("finding has" in e and "words" in e for e in errors)


@pytest.mark.parametrize("field", ["hypothesis", "finding", "key_stats", "owner"])
def test_each_new_field_is_required(tmp_path, field):
    out, skip = [], False
    for ln in finding().splitlines(keepends=True):
        if ln.startswith(f"  {field}:"):
            skip = True
            continue
        if skip and ln.startswith("    - "):
            continue
        skip = False
        out.append(ln)
    root = make_repo(tmp_path, section("01-alpha", "".join(out)))
    errors, _ = run(root)
    assert any("missing field" in e and field in e for e in errors)


@pytest.mark.parametrize("owner", ["vera", "tilly", "fx-1150", "FX-117", "bot-117"])
def test_owner_must_be_bot_id(tmp_path, owner):
    root = make_repo(tmp_path, section("01-alpha", finding(owner=owner)))
    errors, _ = run(root)
    assert any("owner" in e for e in errors)


def test_old_field_names_fail(tmp_path):
    old = finding().replace("  owner: fx-117", "  owner_bot: vera").replace("  hypothesis:", "  claim:")
    root = make_repo(tmp_path, section("01-alpha", old))
    errors, _ = run(root)
    assert any("missing field" in e and "owner" in e and "hypothesis" in e for e in errors)


def test_number_in_finding_missing_from_numbers_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(
        finding_text="One flipped input bit changed 128.1 output bits on average.")))
    errors, _ = run(root)
    assert any("'128.1'" in e and "not in numbers" in e for e in errors)


def test_number_in_key_stats_missing_from_numbers_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(stat="matched 7 of 10 runs")))
    errors, _ = run(root)
    assert any("not in numbers" in e for e in errors)


def test_markdown_in_key_stats_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(stat="mean **128.11**")))
    errors, _ = run(root)
    assert any("markdown" in e for e in errors)


def test_too_many_key_stats_fails(tmp_path):
    many = finding().replace('    - "mean bits changed 128.11"\n', '    - "mean bits changed 128.11"\n' * 4)
    root = make_repo(tmp_path, section("01-alpha", many))
    errors, _ = run(root)
    assert any("key_stats must be" in e for e in errors)


def test_number_from_results_json_passes(tmp_path):
    f = finding(number="128.1078").replace(
        "source_file: labs/01-alpha/README.md", "source_file: labs/01-alpha/out/results.json")
    root = make_repo(tmp_path, section("01-alpha", f.replace("128.11", "128.1078")))
    errors, _ = run(root)
    assert errors == []


def test_source_outside_lab_fails(tmp_path):
    f = finding().replace("source_file: labs/01-alpha/README.md", "source_file: README.md")
    root = make_repo(tmp_path, section("01-alpha", f))
    errors, _ = run(root)
    assert any("must be a file inside labs/01-alpha/" in e for e in errors)


# ---- cipher-lab rules ---------------------------------------------------------------------

def test_owner_must_be_fx_117(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(owner="fx-115")))
    errors, _ = run(root)
    assert any("must be fx-117" in e for e in errors)


@pytest.mark.parametrize("fid", ["ud-alpha-one", "fw-alpha-one", "alpha-one", "cl-Alpha"])
def test_id_must_start_with_cl(tmp_path, fid):
    root = make_repo(tmp_path, section("01-alpha", finding(fid=fid)))
    errors, _ = run(root)
    assert any("cl-<lab-slug>" in e for e in errors)


def test_region_must_be_global(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(region="US")))
    errors, _ = run(root)
    assert any("region" in e for e in errors)


@pytest.mark.parametrize("topic", ["hashing", "commitments", "merkle", "quantum", "number-theory", "elliptic-curves", "bitcoin", "zero-knowledge", "post-quantum", "markets", "lattice"])
def test_allowed_topics_pass(tmp_path, topic):
    root = make_repo(tmp_path, section("01-alpha", finding(topic=topic)))
    errors, _ = run(root)
    assert errors == []


@pytest.mark.parametrize("topic", ["rates", "methods", "Hashing", "number_theory", "number theory", "elliptic_curves", "ec", "Bitcoin", "btc", "zk", "zero_knowledge", "pq", "post_quantum", "Markets", "market", "mev", "lattices", "Lattice", "hnp"])
def test_other_topics_fail(tmp_path, topic):
    root = make_repo(tmp_path, section("01-alpha", finding(topic=topic)))
    errors, _ = run(root)
    assert any("topic" in e for e in errors)


def test_section_heading_must_be_numbered_lab(tmp_path):
    body = section("alpha", finding(lab="alpha"))
    root = make_repo(tmp_path, body, labs=("alpha",))
    errors, _ = run(root)
    assert any("labs/<NN-name>" in e for e in errors)


def test_caveat_is_optional_and_accepted(tmp_path):
    cav = '  caveat: "A hash does not hide a low-entropy input."\n'
    root = make_repo(tmp_path, section("01-alpha", finding(extra=cav)))
    errors, _ = run(root)
    assert errors == []


def test_long_caveat_fails(tmp_path):
    cav = "  caveat: " + " ".join(["word"] * 21) + "\n"
    root = make_repo(tmp_path, section("01-alpha", finding(extra=cav)))
    errors, _ = run(root)
    assert any("caveat has 21 words" in e for e in errors)


def test_empty_caveat_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(extra='  caveat: ""\n')))
    errors, _ = run(root)
    assert any("caveat must be a non-empty string" in e for e in errors)


def test_number_in_caveat_missing_from_numbers_fails(tmp_path):
    cav = '  caveat: "Only 3 runs were checked."\n'
    root = make_repo(tmp_path, section("01-alpha", finding(extra=cav)))
    errors, _ = run(root)
    assert any("'3'" in e and "not in numbers" in e for e in errors)


def test_markdown_in_caveat_fails(tmp_path):
    cav = '  caveat: "Not **audited** code."\n'
    root = make_repo(tmp_path, section("01-alpha", finding(extra=cav)))
    errors, _ = run(root)
    assert any("markdown" in e for e in errors)


def test_other_unknown_field_still_fails(tmp_path):
    root = make_repo(tmp_path, section("01-alpha", finding(extra="  note: extra\n")))
    errors, _ = run(root)
    assert any("unknown field" in e and "note" in e for e in errors)
