#!/usr/bin/env python3
"""Sync the authoritative skill count into README.md, marketplace.json, plugin.json.

Single source of truth; previously this lived as an inline ``python3 << 'EOF'``
block in .github/workflows/update-index.yml.

Usage:
    python3 tools/sync-skill-count.py
"""
import json
import re

from skill_lib import count_skills


def main():
    # Authoritative count: directories under skills/ that contain a SKILL.md
    # and are not .bak backups (matches index.json generation).
    count = count_skills()
    print(f"Authoritative skill count: {count}")

    # README.md — replace the skills badge and every "<NNN> ... skills" phrase.
    with open("README.md", encoding="utf-8") as f:
        readme = f.read()
    readme = re.sub(r"(badge/skills-)\d+", rf"\g<1>{count}", readme)
    # "754 production-grade", "754 structured", "754 skills", "all 754 skills",
    # "Scans 754 skill", "contains **754 skills**", BibTeX "{754 structured"
    readme = re.sub(r"\b\d+(?=\s+production-grade cybersecurity skills)", str(count), readme)
    readme = re.sub(r"\b\d+(?=\s+structured cybersecurity skills)", str(count), readme)
    readme = re.sub(r"(all\s+)\d+(?=\s+skills)", rf"\g<1>{count}", readme)
    readme = re.sub(r"(Scans\s+)\d+(?=\s+skill\b)", rf"\g<1>{count}", readme)
    readme = re.sub(r"(contains\s+\*\*)\d+(?=\s+skills\*\*)", rf"\g<1>{count}", readme)
    readme = re.sub(r"(\{)\d+(?=\s+structured cybersecurity skills)", rf"\g<1>{count}", readme)
    with open("README.md", "w", encoding="utf-8") as f:
        f.write(readme)

    # marketplace.json + plugin.json — patch "<NNN> cybersecurity skills" in descriptions.
    for path in (".claude-plugin/marketplace.json", ".claude-plugin/plugin.json"):
        with open(path, encoding="utf-8") as f:
            data = f.read()
        data = re.sub(r"\b\d+(?=\s+cybersecurity skills)", str(count), data)
        json.loads(data)  # fail loudly if the regex broke JSON
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)

    print("Synced skill count into README.md, marketplace.json, plugin.json")


if __name__ == "__main__":
    main()
