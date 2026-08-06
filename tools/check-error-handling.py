#!/usr/bin/env python3
"""Check that skill code does not silently swallow errors.

A security tool that hides its own failures is worse than one that has none:
an aborted scan looks exactly like a clean result. This checker enforces three
rules across every Python script in the repository, and across every ```python
block inside SKILL.md / reference documentation:

  1. Every file must parse (a script that never compiles cannot be run at all).
  2. No bare ``except:`` or ``except BaseException:`` - they also swallow
     KeyboardInterrupt and SystemExit.
  3. A handler must not discard the exception silently. It has to do at least
     one of:
       - report it (print / logging / warnings / sys.stderr.write / a callable
         whose name mentions log, warn, error, report or emit),
       - re-raise it or raise something else,
       - return a value computed from it,
     or, when suppression really is the correct behaviour, say so with an
     inline comment on the handler body, e.g.::

         except ValueError:
             continue  # not Base64; the keyword check below still applies

Usage:
    python3 tools/check-error-handling.py            # whole repository
    python3 tools/check-error-handling.py path ...   # specific files or dirs
"""

from __future__ import annotations

import argparse
import ast
import io
import re
import sys
import token
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

REPORTING_NAME = re.compile(r"log|warn|error|report|emit|print|stderr", re.IGNORECASE)

PYTHON_FENCE = re.compile(r"^```(?:python|py|python3)\s*$", re.IGNORECASE)


class Finding:
    def __init__(self, path: Path, line: int, rule: str, detail: str) -> None:
        self.path = path
        self.line = line
        self.rule = rule
        self.detail = detail

    def __str__(self) -> str:
        rel = self.path.relative_to(REPO_ROOT) if self.path.is_absolute() else self.path
        return f"{rel}:{self.line}: [{self.rule}] {self.detail}"


def _is_silent_body(body: list[ast.stmt]) -> str | None:
    """Return a description of the discarded control flow, or None."""
    if len(body) != 1:
        return None
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return "pass"
    if isinstance(stmt, ast.Continue):
        return "continue"
    if isinstance(stmt, ast.Break):
        return "break"
    if isinstance(stmt, ast.Return):
        if stmt.value is None:
            return "return"
        if isinstance(stmt.value, ast.Constant) and any(
            stmt.value.value is v or stmt.value.value == v for v in ("", 0, False, None)
        ):
            return f"return {ast.unparse(stmt.value)}"
        if isinstance(stmt.value, (ast.List, ast.Dict, ast.Tuple)) and not (
            getattr(stmt.value, "elts", None) or getattr(stmt.value, "keys", None)
        ):
            return f"return {ast.unparse(stmt.value)}"
    return None


def _reports_or_reraises(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            if REPORTING_NAME.search(name):
                return True
    return False


def _comment_lines(source: str) -> set[int]:
    """Line numbers carrying a comment. Tokenizing avoids false positives from
    '#' inside string literals."""
    lines: set[int] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == token.COMMENT:
                lines.add(tok.start[0])
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass  # intentionally ignored: ast.parse already validated the source
    return lines


def _body_is_explained(handler: ast.ExceptHandler, comments: set[int]) -> bool:
    """True when a comment inside the handler documents the suppression."""
    start = handler.body[0].lineno
    end = handler.body[-1].end_lineno or handler.body[-1].lineno
    return any(line in comments for line in range(start, end + 1))


def check_source(source: str, path: Path, line_offset: int = 0) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        findings.append(
            Finding(
                path,
                (exc.lineno or 1) + line_offset,
                "syntax",
                f"does not parse: {exc.msg}",
            )
        )
        return findings

    comments = _comment_lines(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        line = node.lineno + line_offset

        caught = node.type
        if caught is None:
            findings.append(
                Finding(path, line, "bare-except", "bare `except:` also swallows KeyboardInterrupt/SystemExit")
            )
        elif isinstance(caught, ast.Name) and caught.id == "BaseException":
            findings.append(
                Finding(path, line, "bare-except", "`except BaseException` also swallows KeyboardInterrupt/SystemExit")
            )

        discarded = _is_silent_body(node.body)
        if discarded and not _reports_or_reraises(node) and not _body_is_explained(node, comments):
            findings.append(
                Finding(
                    path,
                    line,
                    "silent-except",
                    f"exception discarded by `{discarded}` - report it, re-raise it, "
                    f"or add a comment explaining why suppressing it is correct",
                )
            )
    return findings


def check_python_file(path: Path) -> list[Finding]:
    return check_source(path.read_text(encoding="utf-8"), path)


def check_markdown_file(path: Path) -> list[Finding]:
    """Check ```python blocks. Snippets that do not parse are skipped: docs
    legitimately contain fragments and shell heredocs."""
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    start = None
    for i, line in enumerate(lines):
        if start is None:
            if PYTHON_FENCE.match(line):
                start = i
        elif line.startswith("```"):
            block = "\n".join(lines[start + 1 : i])
            try:
                ast.parse(block)
            except SyntaxError:
                start = None
                continue  # documentation fragment, not a runnable snippet
            findings.extend(check_source(block, path, line_offset=start + 1))
            start = None
    return findings


def iter_targets(paths: list[Path]):
    for path in paths:
        if path.is_file():
            yield path
            continue
        for candidate in sorted(path.rglob("*")):
            if candidate.suffix in (".py", ".md") and candidate.is_file():
                yield candidate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", type=Path, help="files or directories (default: whole repository)")
    parser.add_argument("--no-docs", action="store_true", help="check .py files only")
    args = parser.parse_args()

    targets = args.paths or [REPO_ROOT / "skills", REPO_ROOT / "tools"]
    missing = [p for p in targets if not p.exists()]
    if missing:
        print(f"error: no such path: {', '.join(str(p) for p in missing)}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    scanned = 0
    for target in iter_targets(targets):
        try:
            if target.suffix == ".py":
                findings.extend(check_python_file(target))
            elif target.suffix == ".md" and not args.no_docs:
                findings.extend(check_markdown_file(target))
            else:
                continue
        except OSError as exc:
            print(f"error: cannot read {target}: {exc}", file=sys.stderr)
            return 2
        except UnicodeDecodeError as exc:
            print(f"error: {target} is not valid UTF-8: {exc}", file=sys.stderr)
            return 2
        scanned += 1

    for finding in sorted(findings, key=lambda f: (str(f.path), f.line)):
        print(finding)

    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.rule] = counts.get(finding.rule, 0) + 1

    print(f"\nScanned {scanned} file(s).")
    if findings:
        summary = ", ".join(f"{rule}: {n}" for rule, n in sorted(counts.items()))
        print(f"FAIL - {len(findings)} error-handling issue(s) ({summary})")
        return 1
    print("PASS - no silently swallowed errors found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
