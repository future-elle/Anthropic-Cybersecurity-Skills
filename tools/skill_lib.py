#!/usr/bin/env python3
"""Shared, stdlib-only helpers for Anthropic-Cybersecurity-Skills repo tooling.

This module is the single source of truth for the two operations that were
previously copy-pasted across ``tools/validate-skill.py`` and the inline
``python3 << 'EOF'`` blocks in the GitHub workflows:

1. Parsing the YAML frontmatter of a ``SKILL.md`` file (:func:`parse_frontmatter`).
2. Discovering skill directories / iterating their frontmatter
   (:func:`iter_skill_dirs`, :func:`iter_skills`, :func:`count_skills`).

Keeping these here means a change to the frontmatter grammar or the
".bak backup dirs are skipped" rule only has to be made once.
"""
import glob
import os
import re

# Skill directories live directly under this path (relative to the repo root,
# which is the CWD used by both CI and the CLI tools).
SKILLS_DIR = "skills"

KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def parse_frontmatter(text):
    """Extract YAML frontmatter as a dict (simple stdlib-only parser).

    Handles the common SKILL.md patterns:
    - key: scalar value
    - key: [inline, list]
    - key:\n  - list\n  - items
    - key: >-  (folded scalar — content on following indented lines)

    Edge case note: ``list_values`` is reset to ``[]`` whenever a new key
    with a scalar value is encountered, so a list from a prior block cannot
    leak into an unrelated key.  The only remaining theoretical edge case is
    a key with *no* value that is immediately followed by non-list, non-empty
    lines that look like scalars — those lines are currently ignored (the key
    is treated as having no value).  This is acceptable for well-formed SKILL.md
    files and matches the behaviour contributors expect.

    Returns ``None`` when the text has no ``---`` delimited frontmatter block.
    """
    if not text.startswith("---"):
        return None
    end = text.find("---", 3)
    if end == -1:
        return None
    block = text[3:end].strip()
    data = {}
    current_key = None
    list_values: list = []
    in_folded = False  # True when we are collecting a YAML >- / > folded scalar
    folded_lines: list = []

    for line in block.split("\n"):
        stripped = line.strip()

        # Flush a completed folded scalar when we hit the next top-level key.
        if in_folded and stripped and not line.startswith(" ") and not line.startswith("\t"):
            if current_key and folded_lines:
                data[current_key] = " ".join(folded_lines)
            in_folded = False
            folded_lines = []
            current_key = None

        if in_folded:
            if stripped:
                folded_lines.append(stripped)
            continue

        if not stripped or stripped.startswith("#"):
            continue

        # Handle list items (must come before key: value to avoid misparse).
        if stripped.startswith("- ") and current_key:
            list_values.append(stripped[2:].strip().strip('"').strip("'"))
            data[current_key] = list(list_values)  # copy so future mutations don't leak
            continue

        # Only TOP-LEVEL keys (column 0) define frontmatter fields. An indented
        # ``key: value`` line belongs to a nested structure (e.g. a framework
        # mapping object that has its own ``name:``/``id:``) and must NOT be
        # treated as a top-level field — otherwise a nested ``name:`` clobbers
        # the skill's real ``name``.
        if line[:1].isspace():
            continue

        # Handle inline list: tags: [a, b, c]
        m = re.match(r"^(\w[\w_-]*):\s*\[(.+)\]\s*$", stripped)
        if m:
            current_key = m.group(1)
            items = [i.strip().strip('"').strip("'") for i in m.group(2).split(",")]
            data[current_key] = items
            list_values = list(items)
            continue

        # Handle key: >- or key: > (folded scalar start)
        m = re.match(r"^(\w[\w_-]*):\s*>[-|]?\s*$", stripped)
        if m:
            current_key = m.group(1)
            list_values = []
            in_folded = True
            folded_lines = []
            continue

        # Handle key: value (plain scalar)
        m = re.match(r'^(\w[\w_-]*):\s*(.*)$', stripped)
        if m:
            current_key = m.group(1)
            val = m.group(2).strip().strip('"').strip("'")
            list_values = []  # reset; new scalar key cannot inherit a prior list
            if val:
                data[current_key] = val
            # If val is empty the key is present but value-less (e.g. start of block list)
            continue

    # Flush any trailing folded scalar.
    if in_folded and current_key and folded_lines:
        data[current_key] = " ".join(folded_lines)

    return data


def iter_skill_dirs(skills_dir=SKILLS_DIR, skip_bak=True):
    """Yield skill directory paths (no trailing separator), sorted by name.

    ``.bak`` backup directories are skipped by default — they are stale copies
    without a valid SKILL.md.  ``glob`` may return OS-native separators, so the
    trailing separator is normalized before sorting and the ``.bak`` check.
    Sorting is by directory name (not the glob path), so a name that is a prefix
    of another sorts first — matching ``sorted(os.listdir(...))`` ordering.
    """
    dirs = (d.rstrip("/\\") for d in glob.glob(os.path.join(skills_dir, "*/")))
    for name in sorted(dirs, key=os.path.basename):
        if skip_bak and name.endswith(".bak"):
            continue
        yield name


def read_frontmatter(skill_dir):
    """Return the parsed frontmatter dict for ``skill_dir``.

    Returns ``None`` if the directory has no readable SKILL.md or the file has
    no valid frontmatter block.
    """
    skill_md = os.path.join(skill_dir, "SKILL.md")
    if not os.path.isfile(skill_md):
        return None
    try:
        with open(skill_md, encoding="utf-8") as f:
            content = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    return parse_frontmatter(content)


def iter_skills(skills_dir=SKILLS_DIR, skip_bak=True):
    """Yield ``(skill_name, skill_dir, frontmatter)`` for dirs with a SKILL.md.

    Directories without a SKILL.md are skipped.  ``frontmatter`` is always a
    dict (empty when the file exists but has no valid frontmatter).
    """
    for skill_dir in iter_skill_dirs(skills_dir, skip_bak):
        skill_md = os.path.join(skill_dir, "SKILL.md")
        if not os.path.isfile(skill_md):
            continue
        yield os.path.basename(skill_dir), skill_dir, (read_frontmatter(skill_dir) or {})


def count_skills(skills_dir=SKILLS_DIR, skip_bak=True):
    """Authoritative skill count: directories with a SKILL.md (excluding .bak)."""
    return sum(1 for _ in iter_skills(skills_dir, skip_bak))
