#!/usr/bin/env python3
"""Regenerate index.json from the skills/ directory.

Single source of truth for the marketplace index; previously this lived as an
inline ``python3 << 'EOF'`` block in .github/workflows/update-index.yml.

Usage:
    python3 tools/generate-index.py
"""
import json
from datetime import datetime, timezone

from skill_lib import iter_skills

INDEX_PATH = "index.json"
INDEX_VERSION = "1.1.0"
REPOSITORY = "https://github.com/mukul975/Anthropic-Cybersecurity-Skills"


def build_index():
    skills = []
    for name, _skill_dir, fm in iter_skills():
        description = fm.get("description", "")
        if isinstance(description, list):
            description = " ".join(description)
        skills.append({
            "name": name,
            "description": description,
            "domain": "cybersecurity",
            "path": f"skills/{name}",
        })

    return {
        "version": INDEX_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": REPOSITORY,
        "domain": "cybersecurity",
        "total_skills": len(skills),
        "skills": skills,
    }


def main():
    index = build_index()
    with open(INDEX_PATH, "w", encoding="utf-8") as f:
        json.dump(index, f, separators=(",", ":"))
    print(f"Updated index.json: {index['total_skills']} skills")


if __name__ == "__main__":
    main()
