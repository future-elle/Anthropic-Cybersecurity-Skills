"""Unit tests for ``tools/validate-skill.py`` — the validator CI runs on every PR."""
import os

import pytest

VALID_FRONTMATTER = """---
name: performing-sample-audit
description: A sufficiently long description of the skill that clears the fifty character minimum.
domain: cybersecurity
subdomain: cloud-security
tags: [cloud, audit]
version: 1.0.0
author: Test Author
license: Apache-2.0
---

# Body
"""


def make_frontmatter(**overrides) -> str:
    """Build a SKILL.md string from the valid template with field overrides."""
    fields = {
        "name": "performing-sample-audit",
        "description": (
            "A sufficiently long description of the skill that clears the "
            "fifty character minimum."
        ),
        "domain": "cybersecurity",
        "subdomain": "cloud-security",
        "tags": "[cloud, audit]",
        "version": "1.0.0",
        "author": "Test Author",
        "license": "Apache-2.0",
    }
    fields.update({k: v for k, v in overrides.items() if v is not None})
    for key, value in overrides.items():
        if value is None:
            fields.pop(key, None)
    body = "\n".join(f"{k}: {v}" for k, v in fields.items())
    return f"---\n{body}\n---\n\n# Body\n"


# ---------------------------------------------------------------------------
# parse_frontmatter
# ---------------------------------------------------------------------------

def test_parse_frontmatter_scalars_and_inline_list(validator):
    fm = validator.parse_frontmatter(VALID_FRONTMATTER)
    assert fm["name"] == "performing-sample-audit"
    assert fm["domain"] == "cybersecurity"
    assert fm["tags"] == ["cloud", "audit"]
    assert fm["description"].startswith("A sufficiently long")


def test_parse_frontmatter_requires_leading_delimiter(validator):
    assert validator.parse_frontmatter("name: no-frontmatter\n") is None


def test_parse_frontmatter_requires_closing_delimiter(validator):
    assert validator.parse_frontmatter("---\nname: unterminated\n") is None


def test_parse_frontmatter_block_list(validator):
    text = "---\ntags:\n  - alpha\n  - beta\nname: x\n---\n"
    fm = validator.parse_frontmatter(text)
    assert fm["tags"] == ["alpha", "beta"]
    assert fm["name"] == "x"


def test_parse_frontmatter_list_does_not_leak_into_next_scalar_key(validator):
    text = "---\ntags:\n  - alpha\n  - beta\nauthor: someone\n---\n"
    fm = validator.parse_frontmatter(text)
    assert fm["tags"] == ["alpha", "beta"]
    assert fm["author"] == "someone"


def test_parse_frontmatter_folded_scalar_is_joined(validator):
    text = (
        "---\n"
        "description: >-\n"
        "  first line of the description\n"
        "  second line of the description\n"
        "name: folded-skill\n"
        "---\n"
    )
    fm = validator.parse_frontmatter(text)
    assert fm["description"] == (
        "first line of the description second line of the description"
    )
    assert fm["name"] == "folded-skill"


def test_parse_frontmatter_trailing_folded_scalar_is_flushed(validator):
    text = "---\nname: x\ndescription: >-\n  only line\n---\n"
    assert validator.parse_frontmatter(text)["description"] == "only line"


def test_parse_frontmatter_ignores_nested_keys(validator):
    """An indented ``name:`` inside a mapping must not clobber the top-level name."""
    text = (
        "---\n"
        "name: top-level-name\n"
        "frameworks:\n"
        "  attack:\n"
        "    name: nested-name\n"
        "    id: T1059\n"
        "---\n"
    )
    fm = validator.parse_frontmatter(text)
    assert fm["name"] == "top-level-name"


def test_parse_frontmatter_ignores_comments_and_blank_lines(validator):
    text = "---\n# a comment\n\nname: commented-skill\n---\n"
    fm = validator.parse_frontmatter(text)
    assert fm == {"name": "commented-skill"}


def test_parse_frontmatter_strips_quotes(validator):
    fm = validator.parse_frontmatter("---\nname: \"quoted-name\"\nauthor: 'someone'\n---\n")
    assert fm["name"] == "quoted-name"
    assert fm["author"] == "someone"


def test_parse_frontmatter_valueless_key_is_absent(validator):
    fm = validator.parse_frontmatter("---\nname: x\ntags:\n---\n")
    assert "tags" not in fm


# ---------------------------------------------------------------------------
# validate_skill
# ---------------------------------------------------------------------------

def test_validate_skill_accepts_valid_skill(validator, skill_dir):
    assert validator.validate_skill(skill_dir(VALID_FRONTMATTER)) == []


def test_validate_skill_missing_file(validator, tmp_path):
    errors = validator.validate_skill(str(tmp_path))
    assert len(errors) == 1
    assert "SKILL.md not found" in errors[0]


def test_validate_skill_reports_non_utf8_file(validator, tmp_path):
    directory = tmp_path / "binary-skill"
    directory.mkdir()
    (directory / "SKILL.md").write_bytes(b"---\nname: \xff\xfe-invalid\n---\n")
    errors = validator.validate_skill(str(directory))
    assert len(errors) == 1
    assert "Encoding error" in errors[0]


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root bypasses file permission checks",
)
def test_validate_skill_reports_unreadable_file(validator, tmp_path):
    directory = tmp_path / "unreadable-skill"
    directory.mkdir()
    skill_md = directory / "SKILL.md"
    skill_md.write_text(VALID_FRONTMATTER, encoding="utf-8")
    skill_md.chmod(0o000)
    try:
        errors = validator.validate_skill(str(directory))
    finally:
        skill_md.chmod(0o644)
    assert len(errors) == 1
    assert "Could not read SKILL.md" in errors[0]


def test_validate_skill_missing_frontmatter(validator, skill_dir):
    errors = validator.validate_skill(skill_dir("# Just a heading\n"))
    assert errors == ["No valid YAML frontmatter found (must start with ---)"]


def test_validate_skill_reports_every_missing_required_field(validator, skill_dir):
    errors = validator.validate_skill(skill_dir("---\nfoo: bar\n---\n"))
    for field in validator.REQUIRED_FIELDS:
        assert f"Missing required field: {field}" in errors


@pytest.mark.parametrize("bad_name", ["Not_Kebab", "has spaces", "Trailing-", "UPPER"])
def test_validate_skill_rejects_non_kebab_names(validator, skill_dir, bad_name):
    errors = validator.validate_skill(skill_dir(make_frontmatter(name=bad_name)))
    assert any("not valid kebab-case" in e for e in errors)


def test_validate_skill_rejects_overlong_name(validator, skill_dir):
    long_name = "-".join(["abc"] * 20)  # 79 chars
    errors = validator.validate_skill(skill_dir(make_frontmatter(name=long_name)))
    assert any("Name too long" in e for e in errors)


def test_validate_skill_rejects_short_description(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(description="too short")))
    assert any("Description too short" in e for e in errors)


def test_validate_skill_rejects_list_description(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(description="[a, b]")))
    assert "Description must be a string value, not a list" in errors


def test_validate_skill_rejects_wrong_domain(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(domain="networking")))
    assert any("Domain must be 'cybersecurity'" in e for e in errors)


def test_validate_skill_rejects_unknown_subdomain(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(subdomain="quantum-security")))
    assert any("Unknown subdomain 'quantum-security'" in e for e in errors)


def test_validate_skill_accepts_alias_subdomain_with_warning(validator, skill_dir, capsys):
    errors = validator.validate_skill(skill_dir(make_frontmatter(subdomain="red-team")))
    assert errors == []
    assert "canonical form is 'red-teaming'" in capsys.readouterr().out


def test_validate_skill_canonical_subdomain_emits_no_warning(validator, skill_dir, capsys):
    validator.validate_skill(skill_dir(make_frontmatter(subdomain="red-teaming")))
    assert capsys.readouterr().out == ""


def test_validate_skill_requires_two_tags(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(tags="[only-one]")))
    assert "Need at least 2 tags, got 1" in errors


def test_validate_skill_counts_single_string_tag_as_one(validator, skill_dir):
    errors = validator.validate_skill(skill_dir(make_frontmatter(tags="solo")))
    assert "Need at least 2 tags, got 1" in errors


def test_alias_map_covers_every_allowed_subdomain(validator):
    assert set(validator._ALIAS_TO_CANONICAL) == validator.ALLOWED_SUBDOMAINS
    for canonical in validator._SUBDOMAIN_ALIASES:
        assert validator._ALIAS_TO_CANONICAL[canonical] == canonical


# ---------------------------------------------------------------------------
# main / CLI
# ---------------------------------------------------------------------------

def test_main_without_arguments_exits_1(validator, monkeypatch, capsys):
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py"])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 1
    assert "Usage:" in capsys.readouterr().out


def test_main_single_valid_skill_exits_0(validator, monkeypatch, skill_dir, capsys):
    directory = skill_dir(VALID_FRONTMATTER)
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py", directory])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "PASS" in out
    assert "Failed: 0" in out


def test_main_single_invalid_skill_exits_1(validator, monkeypatch, skill_dir, capsys):
    directory = skill_dir(make_frontmatter(domain="networking"))
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py", directory])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 1
    assert "FAIL" in capsys.readouterr().out


def test_main_all_skips_bak_directories(validator, monkeypatch, tmp_path, capsys):
    for name in ("good-skill", "stale-skill.bak"):
        directory = tmp_path / "skills" / name
        directory.mkdir(parents=True)
        (directory / "SKILL.md").write_text(VALID_FRONTMATTER, encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py", "--all"])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "good-skill" in out
    assert "stale-skill.bak" not in out
    assert "Total: 1" in out


def test_main_all_without_skills_directory_exits_1(validator, monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py", "--all"])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 1
    assert "Run from the repository root" in capsys.readouterr().out


def test_main_skips_paths_that_are_not_directories(validator, monkeypatch, tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    monkeypatch.setattr(validator.sys, "argv", ["validate-skill.py", str(missing)])
    with pytest.raises(SystemExit) as exc:
        validator.main()
    assert exc.value.code == 0
    assert "SKIP" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Repository-wide invariant
# ---------------------------------------------------------------------------

def test_all_shipped_skills_pass_validation(validator, repo_root):
    failures = {}
    for directory in sorted((repo_root / "skills").iterdir()):
        if not directory.is_dir() or directory.name.endswith(".bak"):
            continue
        errors = validator.validate_skill(str(directory))
        if errors:
            failures[directory.name] = errors
    assert failures == {}
