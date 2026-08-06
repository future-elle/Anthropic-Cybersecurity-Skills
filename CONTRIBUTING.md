# Contributing to Anthropic-Cybersecurity-Skills

## How to add a new skill

1. Create a new directory: `skills/your-skill-name/`
2. Add a `SKILL.md` file with required YAML frontmatter:
   ```yaml
   ---
   name: your-skill-name
   description: >-
     Clear description of what this skill does and when
     an AI agent should activate it. Include keywords.
   domain: cybersecurity
   subdomain: [category]
   tags: [tag1, tag2, tag3]
   version: "1.0"
   author: your-github-username
   license: Apache-2.0
   ---
   ```
3. Write clear, step-by-step instructions in the Markdown body using these sections:
   - ## When to Use
   - ## Prerequisites
   - ## Workflow (numbered steps with real commands)
   - ## Key Concepts (table)
   - ## Tools & Systems
   - ## Common Scenarios
   - ## Output Format
4. (Optional) Add supporting files:
   - `references/standards.md` — Real standard numbers, CVE refs, NIST/MITRE links
   - `references/workflows.md` — Deep technical procedure
   - `scripts/process.py` — Real working helper script
   - `assets/template.md` — Real filled-in checklist/template
5. Submit a PR with title: `Add skill: your-skill-name`

## Skill quality checklist
- [ ] Name is lowercase with hyphens (kebab-case), 1–64 characters
- [ ] Description is clear and includes agent-discovery keywords
- [ ] Instructions are actionable with real commands and tool names
- [ ] Domain and subdomain are set correctly
- [ ] Tags include relevant tools, frameworks, and techniques
- [ ] `python3 tools/validate-skill.py skills/your-skill-name` passes
- [ ] `python3 tools/check-error-handling.py` passes

## Error handling in skill code

These skills drive security investigations, so a failure that is hidden is
worse than no check at all: an aborted scan looks exactly like a clean result.
`tools/check-error-handling.py` runs in CI over every `scripts/*.py` file and
every ` ```python ` block in documentation, and enforces three rules.

1. **Every file must parse.** CI compiles all Python with `compileall`.
2. **No bare `except:` (or `except BaseException:`).** They also swallow
   `KeyboardInterrupt` and `SystemExit`. Catch the exceptions you expect.
3. **Never discard an exception silently.** A handler whose whole body is
   `pass`, `continue`, `break`, or `return None/[]/{}/""/0/False` must either
   report the error, re-raise it, or carry a comment explaining why suppressing
   it is correct.

```python
# Bad - a truncated log now looks identical to a clean host
try:
    event = ET.fromstring(record)
except Exception:
    pass

# Good - the scan stays best-effort, but the gap is visible
try:
    event = ET.fromstring(record)
except ET.ParseError as exc:
    print(f"[warn] skipped unparsable record: {exc!r}", file=sys.stderr)

# Also good - suppression is genuinely part of the algorithm, so say so
try:
    return datetime.strptime(value, fmt)
except ValueError:
    continue  # probing each candidate format in turn
```

Prefer the module's `logging` logger when the script already has one; otherwise
write to `stderr` so warnings never contaminate machine-readable stdout. Do not
let a `main()` exit `0` after a failed step, and always check subprocess return
codes instead of only reading stdout.

## Subdomains
Choose the most appropriate subdomain for your skill:
- web-application-security
- network-security
- penetration-testing
- red-teaming
- digital-forensics
- malware-analysis
- threat-intelligence
- cloud-security
- container-security
- identity-access-management
- cryptography
- vulnerability-management
- compliance-governance
- zero-trust-architecture
- ot-ics-security
- devsecops
- soc-operations
- incident-response
- phishing-defense
- ransomware-defense
- api-security
- mobile-security
- endpoint-security
- threat-hunting

## Code of Conduct
This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By participating, you agree to uphold this code.

## License
By contributing, you agree that your contributions will be licensed under Apache-2.0.
