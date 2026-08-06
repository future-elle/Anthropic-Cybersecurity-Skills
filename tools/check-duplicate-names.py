#!/usr/bin/env python3
"""Fail if two skills declare the same ``name`` in their frontmatter.

Single source of truth; previously this lived as an inline ``python3 << 'EOF'``
block in .github/workflows/validate-skills.yml.

Usage:
    python3 tools/check-duplicate-names.py
"""
import sys
from collections import Counter

from skill_lib import iter_skills


def main():
    names = []
    for _name, _skill_dir, fm in iter_skills():
        name = fm.get("name")
        if name:
            names.append(name)

    duplicates = [name for name, count in Counter(names).items() if count > 1]
    if duplicates:
        print(f"\u274c Duplicate skill names found: {duplicates}")
        sys.exit(1)
    print(f"\u2705 No duplicate names in {len(names)} skills")


if __name__ == "__main__":
    main()
