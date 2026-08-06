#!/usr/bin/env python3
"""Print a Markdown table of skill counts per subdomain (for CI job summaries).

Single source of truth; previously this lived as an inline ``python3 << 'EOF'``
block in .github/workflows/validate-skills.yml.

Usage:
    python3 tools/report-skill-counts.py
"""
from collections import Counter

from skill_lib import iter_skills


def main():
    subdomain_counts = Counter()
    total = 0
    for _name, _skill_dir, fm in iter_skills():
        total += 1
        subdomain = fm.get("subdomain")
        if subdomain:
            subdomain_counts[subdomain] += 1

    print(f"**Total Skills: {total}**")
    print("")
    print("| Subdomain | Count |")
    print("|-----------|-------|")
    for sd, count in sorted(subdomain_counts.items(), key=lambda x: -x[1]):
        print(f"| {sd} | {count} |")


if __name__ == "__main__":
    main()
