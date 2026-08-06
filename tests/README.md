# Unit tests

Tests for the repository's Python code: the shared `tools/validate-skill.py`
validator that CI runs on every PR, plus the largest skill scripts.

## Running

```bash
pip install -r requirements-dev.txt
pytest                      # all tests
pytest tests/test_validate_skill.py -v
```

With coverage:

```bash
pytest --cov=tools --cov=skills/performing-privacy-impact-assessment \
       --cov=skills/implementing-browser-isolation-for-zero-trust \
       --cov=skills/implementing-iso-27001-information-security-management \
       --cov-report=term-missing
```

## Layout

| File | Module under test |
|---|---|
| `test_validate_skill.py` | `tools/validate-skill.py` |
| `test_privacy_impact_assessment.py` | `skills/performing-privacy-impact-assessment/scripts/agent.py` |
| `test_browser_isolation.py` | `skills/implementing-browser-isolation-for-zero-trust/scripts/agent.py` |
| `test_iso27001_compliance.py` | `skills/implementing-iso-27001-information-security-management/scripts/process.py` |

## Testing a script from a new skill

Skill scripts are standalone files with hyphenated directory names and no
`__init__.py`, so they cannot be imported normally. Load them by path with the
`load_script` helper in `conftest.py` and expose them as a fixture:

```python
# conftest.py
@pytest.fixture(scope="session")
def my_skill_agent():
    return load_script("skills/my-skill/scripts/agent.py")
```

Only scripts whose imports are satisfiable are testable in CI: the test
dependencies are limited to `pytest` and `pytest-cov`, so scripts requiring
`requests`, `boto3`, `pandas`, etc. need those mocked or added to
`requirements-dev.txt` first.
