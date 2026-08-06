"""Unit tests for the browser isolation policy engine.

Covers ``skills/implementing-browser-isolation-for-zero-trust/scripts/agent.py``.
"""
import json
import sys

import pytest


@pytest.fixture
def engine(browser_isolation_agent):
    return browser_isolation_agent.BrowserIsolationPolicyEngine(organization="Acme Corp")


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://example.com/path", "example.com"),
        ("http://example.com", "example.com"),
        ("example.com/a/b", "example.com"),
        ("https://EXAMPLE.com/Path", "example.com"),
        ("  https://example.com  ", "example.com"),
        ("https://example.com:8443/path", "example.com"),
        ("https://sub.example.com", "sub.example.com"),
    ],
)
def test_extract_domain(browser_isolation_agent, url, expected):
    assert browser_isolation_agent._extract_domain(url) == expected


@pytest.mark.parametrize(
    "domain,pattern,expected",
    [
        ("example.com", "example.com", True),
        ("sub.example.com", "example.com", False),
        ("example.com", "*.example.com", True),
        ("sub.example.com", "*.example.com", True),
        ("notexample.com", "*.example.com", False),
        ("example.com.evil.com", "*.example.com", False),
    ],
)
def test_domain_matches(browser_isolation_agent, domain, pattern, expected):
    assert browser_isolation_agent._domain_matches(domain, pattern) is expected


# ---------------------------------------------------------------------------
# classify_url
# ---------------------------------------------------------------------------

def test_classify_url_phishing_pattern_takes_precedence(engine):
    result = engine.classify_url("https://micr0s0ft-login.example.com/auth")
    assert result["category"] == "phishing"
    assert result["risk_level"] == "critical"
    assert result["action"] == "block"
    assert "phishing pattern" in result["reason"]


def test_classify_url_threat_intel_domain_is_blocked(engine):
    engine.add_threat_intel_domains(["Bad-Domain.COM "])
    result = engine.classify_url("https://bad-domain.com/anything")
    assert result["category"] == "malware_hosting"
    assert result["action"] == "block"


def test_add_threat_intel_domains_deduplicates(engine):
    engine.add_threat_intel_domains(["a.com", "b.com"])
    stats = engine.add_threat_intel_domains(["b.com", "c.com"])
    assert stats == {"added": 2, "total": 3}


@pytest.mark.parametrize(
    "url,category,risk_level,action",
    [
        ("https://docs.google.com/doc/1", "cloud_productivity", "low", "allow_direct"),
        ("https://github.com/org/repo", "business_saas", "low", "allow_direct"),
        ("https://stackoverflow.com/q/1", "developer_tools", "low", "allow_direct"),
        ("https://outlook.live.com/mail", "webmail", "medium", "full_isolation"),
        ("https://mega.nz/file/abc", "file_sharing", "high", "full_isolation"),
        ("https://totally-unknown-xyz.top/", "uncategorized", "critical", "block"),
    ],
)
def test_classify_url_categories(engine, url, category, risk_level, action):
    result = engine.classify_url(url)
    assert (result["category"], result["risk_level"], result["action"]) == (
        category,
        risk_level,
        action,
    )


def test_classify_url_falls_back_to_category_patterns(engine):
    """A domain that is in no list can still match a category regex."""
    result = engine.classify_url("https://admin.internal-corp.example/panel")
    assert result["category"] == "admin_console"
    assert result["risk_level"] == "high"
    assert result["action"] == "full_isolation"


def test_classify_url_matches_subdomains_of_known_domains(engine):
    assert engine.classify_url("https://team.slack.com/x")["category"] == "business_saas"


def test_classify_url_medium_risk_uses_dom_reconstruction_when_not_isolating(
    browser_isolation_agent,
):
    engine = browser_isolation_agent.BrowserIsolationPolicyEngine(
        default_isolation_mode="isolate_none"
    )
    assert engine.classify_url("https://outlook.live.com/mail")["action"] == "dom_reconstruction"


@pytest.mark.xfail(
    reason="known gap: suffix matching puts mail.google.com in search_engines (weight 1) "
           "before the webmail category (weight 3) is considered",
    strict=True,
)
def test_classify_url_google_webmail_should_be_webmail(engine):
    assert engine.classify_url("https://mail.google.com/inbox")["category"] == "webmail"


# ---------------------------------------------------------------------------
# Policy management
# ---------------------------------------------------------------------------

def test_add_policy_rejects_unknown_isolation_mode(engine):
    with pytest.raises(ValueError, match="Invalid isolation mode"):
        engine.add_isolation_policy(name="Bad", isolation_mode="teleport")


def test_add_policy_merges_dlp_overrides_onto_defaults(engine, browser_isolation_agent):
    policy = engine.add_isolation_policy(
        name="Restricted", dlp_controls={"disable_download": True}
    )
    defaults = browser_isolation_agent.DEFAULT_DLP_CONTROLS
    assert policy["dlp_controls"]["disable_download"] is True
    assert policy["dlp_controls"]["max_download_size_mb"] == defaults["max_download_size_mb"]
    assert defaults["disable_download"] is False  # defaults are not mutated


def test_add_policy_auto_assigns_incrementing_priority(engine):
    first = engine.add_isolation_policy(name="First")
    second = engine.add_isolation_policy(name="Second")
    assert (first["priority"], second["priority"]) == (1, 2)
    assert first["policy_id"] != second["policy_id"]


def test_policies_are_kept_sorted_by_priority(engine):
    engine.add_isolation_policy(name="Low", priority=10)
    engine.add_isolation_policy(name="High", priority=1)
    assert [p["name"] for p in engine.list_policies()] == ["High", "Low"]


def test_list_policies_returns_summary_fields(engine):
    engine.add_isolation_policy(name="Only", isolation_mode="block")
    assert engine.list_policies() == [
        {
            "policy_id": engine.policies[0]["policy_id"],
            "name": "Only",
            "priority": 1,
            "isolation_mode": "block",
            "enabled": True,
        }
    ]


# ---------------------------------------------------------------------------
# _match_policy
# ---------------------------------------------------------------------------

def test_match_policy_returns_none_when_nothing_matches(engine):
    engine.add_isolation_policy(
        name="Webmail only", match_criteria={"url_categories": ["webmail"]}
    )
    assert engine._match_policy("https://github.com", "business_saas", "low") is None


def test_match_policy_wildcard_category_matches_everything(engine):
    engine.add_isolation_policy(name="Catch all", match_criteria={"url_categories": ["*"]})
    assert engine._match_policy("https://github.com", "business_saas", "low")["name"] == "Catch all"


def test_match_policy_skips_disabled_policies(engine):
    policy = engine.add_isolation_policy(
        name="Disabled", match_criteria={"url_categories": ["*"]}
    )
    policy["enabled"] = False
    assert engine._match_policy("https://github.com", "business_saas", "low") is None


def test_match_policy_honours_risk_level_criterion(engine):
    engine.add_isolation_policy(
        name="Critical only", match_criteria={"risk_levels": ["critical"]}
    )
    assert engine._match_policy("https://x.top", "uncategorized", "low") is None
    assert engine._match_policy("https://x.top", "uncategorized", "critical") is not None


def test_match_policy_honours_domain_criterion(engine):
    engine.add_isolation_policy(
        name="Corp domains", match_criteria={"domains": ["*.acme.com"]}
    )
    assert engine._match_policy("https://intranet.acme.com", "uncategorized", "low") is not None
    assert engine._match_policy("https://evil.com", "uncategorized", "low") is None


def test_match_policy_requires_referrer_when_referrer_criterion_present(engine):
    engine.add_isolation_policy(
        name="From webmail", match_criteria={"referrer_categories": ["webmail"]}
    )
    assert engine._match_policy("https://x.top", "uncategorized", "critical") is None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "critical", referrer="https://outlook.live.com/"
    ) is not None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "critical", referrer="https://github.com/"
    ) is None


def test_match_policy_honours_user_group_criterion(engine):
    engine.add_isolation_policy(
        name="Contractors", match_criteria={"user_groups": ["contractors"]}
    )
    assert engine._match_policy("https://x.top", "uncategorized", "low") is None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "low", user_groups=["staff"]
    ) is None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "low", user_groups=["contractors", "staff"]
    ) is not None


def test_match_policy_file_type_only_policy_skipped_for_page_requests(engine):
    engine.add_isolation_policy(name="Docs only", match_criteria={"file_types": ["docx"]})
    assert engine._match_policy("https://x.top", "uncategorized", "low") is None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "low", file_type="docx"
    ) is not None
    assert engine._match_policy(
        "https://x.top", "uncategorized", "low", file_type="exe"
    ) is None


def test_match_policy_returns_highest_priority_match(engine):
    engine.add_isolation_policy(
        name="Specific", match_criteria={"url_categories": ["webmail"]}, priority=1
    )
    engine.add_isolation_policy(
        name="Catch all", match_criteria={"url_categories": ["*"]}, priority=99
    )
    assert engine._match_policy("https://mail.google.com", "webmail", "medium")["name"] == "Specific"


# ---------------------------------------------------------------------------
# CDR processing
# ---------------------------------------------------------------------------

def test_process_file_cdr_quarantines_unsupported_type(engine):
    result = engine.process_file_cdr("/downloads/malware.exe")
    assert result["status"] == "blocked"
    assert result["quarantined"] is True
    assert result["original"]["extension"] == "exe"


def test_process_file_cdr_quarantines_extensionless_file(engine):
    result = engine.process_file_cdr("/downloads/README")
    assert result["status"] == "blocked"
    assert result["original"]["extension"] == ""


def test_process_file_cdr_uses_real_size_when_file_exists(engine, tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(b"x" * 1000)
    result = engine.process_file_cdr(str(path))
    assert result["original"]["size_bytes"] == 1000
    assert result["reconstructed"]["size_bytes"] <= 1000


def test_process_file_cdr_missing_file_reports_zero_size(engine):
    result = engine.process_file_cdr("/nonexistent/report.pdf")
    assert result["status"] == "processed"
    assert result["original"]["size_bytes"] == 0


def test_process_file_cdr_names_and_caches_reconstructed_file(engine):
    result = engine.process_file_cdr("/downloads/report.docx", source_url="https://x.example")
    assert result["reconstructed"]["filename"] == "report_clean.docx"
    assert result["original"]["source_url"] == "https://x.example"
    assert engine.cdr_results["report.docx"] is result


@pytest.mark.parametrize(
    "profile,expected_severities",
    [
        ("permissive", {"critical"}),
        ("standard", {"high", "critical"}),
        ("strict", {"low", "medium", "high", "critical"}),
    ],
)
def test_process_file_cdr_profile_strictness(engine, profile, expected_severities):
    result = engine.process_file_cdr("/downloads/report.docx", cdr_profile=profile)
    severities = {t["severity"] for t in result["threats_detail"]}
    assert severities <= expected_severities
    assert severities & expected_severities


def test_process_file_cdr_stricter_profiles_find_more_threats(engine):
    counts = [
        engine.process_file_cdr(f"/downloads/report_{p}.docx", cdr_profile=p)["threats_found"]
        for p in ("permissive", "standard", "strict")
    ]
    assert counts[0] < counts[1] < counts[2]


def test_batch_cdr_process_aggregates_counts(engine):
    batch = engine.batch_cdr_process(
        [
            "/downloads/report.docx",   # threats stripped
            "/downloads/photo.png",     # no matching threat types at standard profile
            "/downloads/malware.exe",   # quarantined
        ],
        cdr_profile="standard",
    )
    assert batch["total_processed"] == 3
    assert batch["quarantined_count"] == 1
    assert batch["clean_count"] == 1
    assert batch["threats_neutralized"] > 0
    assert [r["filename"] for r in batch["results"]] == [
        "report.docx", "photo.png", "malware.exe",
    ]


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

def test_create_session_falls_back_to_classification(engine):
    session = engine.create_isolation_session("u@acme.com", "https://unknown-xyz.top/")
    assert session["applied_policy"] == "Default Classification"
    assert session["isolation_mode"] == "block"
    assert session["status"] == "active"
    assert engine.sessions[session["session_id"]] is session


def test_create_session_applies_matching_policy(engine):
    engine.add_isolation_policy(
        name="Isolate Webmail",
        match_criteria={"url_categories": ["webmail"]},
        isolation_mode="read_only_isolation",
        dlp_controls={"disable_copy_paste": True},
    )
    session = engine.create_isolation_session("u@acme.com", "https://outlook.live.com/mail")
    assert session["applied_policy"] == "Isolate Webmail"
    assert session["isolation_mode"] == "read_only_isolation"
    assert session["dlp_controls"]["disable_copy_paste"] is True


def test_create_session_records_start_event(engine):
    session = engine.create_isolation_session("u@acme.com", "https://github.com/x")
    events = engine.get_session_events(session["session_id"])
    assert [e["event_type"] for e in events] == ["session_start"]


def test_get_session_events_unknown_session_is_empty(engine):
    assert engine.get_session_events("SES-NOPE") == []


def test_zero_trust_rule_overrides_policy(engine):
    engine.add_isolation_policy(
        name="Allow Trusted SaaS",
        match_criteria={"url_categories": ["cloud_productivity"]},
        isolation_mode="allow_direct",
    )
    engine.create_zero_trust_integration(
        identity_provider="Azure AD",
        conditional_access_rules=[
            {"name": "Unmanaged Device Isolation",
             "condition": {"device_managed": False},
             "action": "full_isolation",
             "dlp_override": {"disable_download": True}},
        ],
    )
    session = engine.create_isolation_session(
        "u@acme.com",
        "https://docs.google.com/document/d/1",
        device_posture={"managed": False},
    )
    assert session["isolation_mode"] == "full_isolation"
    assert session["applied_policy"] == "Unmanaged Device Isolation"
    assert session["dlp_controls"]["disable_download"] is True


def test_zero_trust_rule_ignored_when_condition_not_met(engine):
    engine.create_zero_trust_integration(
        conditional_access_rules=[
            {"name": "Unmanaged Device Isolation",
             "condition": {"device_managed": False},
             "action": "full_isolation"},
        ],
    )
    session = engine.create_isolation_session(
        "u@acme.com", "https://github.com/x", device_posture={"managed": True}
    )
    assert session["zt_overrides"] == {}
    assert session["applied_policy"] == "Default Classification"


def test_zero_trust_rule_requires_device_posture_to_be_supplied(engine):
    engine.create_zero_trust_integration(
        conditional_access_rules=[
            {"name": "Unmanaged", "condition": {"device_managed": False},
             "action": "full_isolation"},
        ],
    )
    session = engine.create_isolation_session("u@acme.com", "https://github.com/x")
    assert session["zt_overrides"] == {}


@pytest.mark.parametrize(
    "condition,kwargs,should_match",
    [
        ({"user_risk_level": "high"}, {"user_risk_level": "high"}, True),
        ({"user_risk_level": "high"}, {"user_risk_level": "low"}, False),
        ({"user_group": "contractors"}, {"user_groups": ["contractors"]}, True),
        ({"user_group": "contractors"}, {"user_groups": ["staff"]}, False),
        ({"user_group": "contractors"}, {}, False),
        ({"target_category": "business_saas"}, {}, True),
        ({"target_category": "webmail"}, {}, False),
    ],
)
def test_zero_trust_conditions(engine, condition, kwargs, should_match):
    engine.create_zero_trust_integration(
        conditional_access_rules=[
            {"name": "Rule", "condition": condition, "action": "read_only_isolation"},
        ],
    )
    session = engine.create_isolation_session("u@acme.com", "https://github.com/x", **kwargs)
    assert bool(session["zt_overrides"]) is should_match


def test_end_session_marks_ended_and_logs_event(engine):
    session = engine.create_isolation_session("u@acme.com", "https://github.com/x")
    ended = engine.end_session(session["session_id"])
    assert ended["status"] == "ended"
    assert "ended_at" in ended
    assert [e["event_type"] for e in engine.get_session_events(session["session_id"])] == [
        "session_start", "session_end",
    ]


def test_end_session_unknown_id_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.end_session("SES-NOPE")


# ---------------------------------------------------------------------------
# Audit / access evaluation / reporting
# ---------------------------------------------------------------------------

def test_generate_session_audit_with_no_sessions(engine):
    audit = engine.generate_session_audit()
    assert audit["total_sessions"] == 0
    assert audit["isolation_rate"] == 0


def test_generate_session_audit_filters_by_user(engine):
    engine.create_isolation_session("a@acme.com", "https://github.com/x")   # allow_direct
    engine.create_isolation_session("a@acme.com", "https://unknown-xyz.top/")  # block
    engine.create_isolation_session("b@acme.com", "https://unknown-xyz.top/")

    audit = engine.generate_session_audit(user_id="a@acme.com")
    assert audit["total_sessions"] == 2
    assert audit["isolated_sessions"] == 1
    assert audit["direct_sessions"] == 1
    assert audit["isolation_rate"] == 50.0


def test_evaluate_access_request_lists_matched_rules(engine):
    engine.add_isolation_policy(
        name="Isolate Webmail",
        match_criteria={"url_categories": ["webmail"]},
        isolation_mode="read_only_isolation",
    )
    engine.create_zero_trust_integration(
        conditional_access_rules=[
            {"name": "Contractor Restricted",
             "condition": {"user_group": "contractors"},
             "action": "full_isolation"},
        ],
    )
    decision = engine.evaluate_access_request(
        "c@vendor.com", "https://outlook.live.com/mail", user_groups=["contractors"],
        device_posture={"managed": True},
    )
    assert decision["action"] == "full_isolation"
    assert [r["source"] for r in decision["matched_rules"]] == ["zero_trust", "isolation_policy"]
    assert decision["device_posture_evaluated"] is True


def test_evaluate_access_request_without_matches(engine):
    decision = engine.evaluate_access_request("u@acme.com", "https://github.com/x")
    assert decision["matched_rules"] == []
    assert decision["device_posture_evaluated"] is False


def test_generate_compliance_report_counts_sessions_and_cdr(engine):
    engine.create_isolation_session("u@acme.com", "https://github.com/x")       # allow_direct
    engine.create_isolation_session("u@acme.com", "https://unknown-xyz.top/")   # block
    engine.create_isolation_session("u@acme.com", "https://outlook.live.com/")  # full_isolation
    engine.process_file_cdr("/downloads/report.docx")
    engine.process_file_cdr("/downloads/malware.exe")

    report = engine.generate_compliance_report(date_range=("2026-01-01", "2026-01-31"))
    assert report["organization"] == "Acme Corp"
    assert report["total_requests"] == 3
    assert report["blocked_requests"] == 1
    assert report["isolated_requests"] == 2  # blocked sessions count as isolated
    assert report["isolation_rate"] == 66.7
    # Quarantined files return early and are never recorded in cdr_results.
    assert report["cdr_stats"]["total_files"] == 1
    assert report["cdr_stats"]["threats_neutralized"] > 0
    assert report["zero_trust_integration"] is False


@pytest.mark.xfail(
    reason="known gap: process_file_cdr returns before caching quarantined files, "
           "so compliance reporting always shows zero quarantined files",
    strict=True,
)
def test_compliance_report_should_count_quarantined_files(engine):
    engine.process_file_cdr("/downloads/malware.exe")
    assert engine.generate_compliance_report()["cdr_stats"]["files_quarantined"] == 1


def test_generate_compliance_report_with_no_activity(engine):
    report = engine.generate_compliance_report()
    assert report["total_requests"] == 0
    assert report["isolation_rate"] == 0
    assert report["policies_configured"] == 0


# ---------------------------------------------------------------------------
# main / CLI
# ---------------------------------------------------------------------------

def test_main_classify_action(browser_isolation_agent, monkeypatch, capsys):
    monkeypatch.setattr(
        sys, "argv", ["agent.py", "--action", "classify", "--url", "https://github.com/x"]
    )
    browser_isolation_agent.main()
    out = capsys.readouterr().out
    assert "Category: business_saas" in out
    assert "Action: allow_direct" in out


def test_main_cdr_test_action(browser_isolation_agent, monkeypatch, capsys):
    monkeypatch.setattr(
        sys, "argv", ["agent.py", "--action", "cdr_test", "--file", "/downloads/report.docx"]
    )
    browser_isolation_agent.main()
    out = capsys.readouterr().out
    assert "Status: processed" in out
    assert "Clean file: report_clean.docx" in out


def test_main_demo_writes_report(browser_isolation_agent, monkeypatch, tmp_path, capsys):
    output = tmp_path / "rbi_report.json"
    monkeypatch.setattr(
        sys, "argv", ["agent.py", "--action", "demo", "--output", str(output)]
    )
    browser_isolation_agent.main()
    out = capsys.readouterr().out
    assert "Configured 5 isolation policies" in out
    assert "Compliance Report" in out

    report = json.loads(output.read_text())
    assert report["policies_configured"] == 5
    assert report["zero_trust_integration"] is True


def test_main_without_required_parameters_prints_usage(browser_isolation_agent, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["agent.py", "--action", "classify"])
    browser_isolation_agent.main()
    assert "Specify --action and required parameters" in capsys.readouterr().out
