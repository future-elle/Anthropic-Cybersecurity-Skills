"""Unit tests for the Privacy Impact Assessment engine.

Covers ``skills/performing-privacy-impact-assessment/scripts/agent.py``.
"""
import json
import sys

import pytest


@pytest.fixture
def engine(pia_agent):
    return pia_agent.PrivacyImpactAssessmentEngine(
        organization_name="Acme Corp", dpo_email="dpo@acme.example"
    )


@pytest.fixture
def compliant_activity(engine):
    """An activity configured so that no privacy risk rule fires."""
    return engine.register_processing_activity(
        name="Payroll processing",
        description="Monthly payroll run for employees",
        data_controller="Acme Corp",
        data_categories=["name", "email"],
        data_subjects=["contractors"],
        legal_basis="contract",
        retention_period_days=365,
        dsr_mechanism=True,
        encryption_at_rest=True,
        encryption_in_transit=True,
        breach_notification_plan=True,
        privacy_notice=True,
        accuracy_measures=True,
    )


# ---------------------------------------------------------------------------
# _risk_severity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "score,expected",
    [
        (25, "CRITICAL"),
        (20, "CRITICAL"),
        (19.9, "HIGH"),
        (15, "HIGH"),
        (14, "MEDIUM"),
        (10, "MEDIUM"),
        (9, "LOW"),
        (5, "LOW"),
        (4, "INFORMATIONAL"),
        (0, "INFORMATIONAL"),
    ],
)
def test_risk_severity_boundaries(pia_agent, score, expected):
    assert pia_agent._risk_severity(score) == expected


# ---------------------------------------------------------------------------
# register_processing_activity
# ---------------------------------------------------------------------------

def test_register_activity_assigns_id_and_stores_it(engine):
    activity = engine.register_processing_activity(name="CRM sync")
    assert activity["activity_id"].startswith("PA-")
    assert engine.activities[activity["activity_id"]] is activity


def test_register_activity_defaults_empty_collections(engine):
    activity = engine.register_processing_activity(name="Minimal")
    assert activity["data_categories"] == []
    assert activity["data_subjects"] == []
    assert activity["transfer_destinations"] == []
    assert activity["purpose_specified"] is False


def test_register_activity_purpose_specified_follows_description(engine):
    activity = engine.register_processing_activity(name="X", description="A purpose")
    assert activity["purpose_specified"] is True
    assert activity["processing_description"] == "A purpose"


def test_register_activity_extra_kwargs_are_merged(engine):
    activity = engine.register_processing_activity(name="X", dsr_mechanism=True)
    assert activity["dsr_mechanism"] is True


@pytest.mark.parametrize(
    "categories,expected",
    [
        (["name", "job_title"], "low"),
        (["name", "email"], "medium"),
        (["name", "ssn"], "high"),
        (["ssn", "health_data"], "special_category"),
        # Special category wins regardless of ordering.
        (["health_data", "ssn", "email"], "special_category"),
    ],
)
def test_sensitivity_profile_max_sensitivity(engine, categories, expected):
    activity = engine.register_processing_activity(name="X", data_categories=categories)
    assert activity["_sensitivity_profile"]["max_sensitivity"] == expected


def test_sensitivity_profile_weights_and_unknown_category(engine):
    activity = engine.register_processing_activity(
        name="X", data_categories=["ssn", "not_a_known_category"]
    )
    profile = activity["_sensitivity_profile"]
    assert profile["total_weight"] == 4 + 2  # unknown defaults to weight 2
    assert profile["category_count"] == 2
    assert profile["max_sensitivity"] == "high"


# ---------------------------------------------------------------------------
# map_data_flows
# ---------------------------------------------------------------------------

def test_map_data_flows_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.map_data_flows("PA-MISSING", [])


def test_map_data_flows_numbers_flows_and_counts_stages(engine, compliant_activity):
    activity_id = compliant_activity["activity_id"]
    flow_map = engine.map_data_flows(
        activity_id,
        [
            {"stage": "collection", "source": "web", "destination": "api"},
            {"stage": "storage", "source": "api", "destination": "db",
             "encryption_at_rest": True},
        ],
    )
    assert [f["flow_id"] for f in flow_map["flows"]] == ["FL-001", "FL-002"]
    assert flow_map["flow_summary"]["total_stages"] == 2
    assert engine.flow_maps[activity_id] is flow_map


def test_map_data_flows_detects_transit_gap(engine, compliant_activity):
    flow_map = engine.map_data_flows(
        compliant_activity["activity_id"],
        [{"stage": "sharing", "source": "api", "destination": "vendor",
          "encryption_in_transit": False}],
    )
    gaps = flow_map["flow_summary"]["encryption_gaps"]
    assert [g["gap"] for g in gaps] == ["No encryption in transit"]


def test_map_data_flows_detects_at_rest_gap(engine, compliant_activity):
    flow_map = engine.map_data_flows(
        compliant_activity["activity_id"],
        [{"stage": "storage", "source": "api", "destination": "db",
          "encryption_at_rest": False}],
    )
    gaps = flow_map["flow_summary"]["encryption_gaps"]
    assert [g["gap"] for g in gaps] == ["No encryption at rest"]


def test_map_data_flows_ignores_encryption_for_untracked_stages(engine, compliant_activity):
    flow_map = engine.map_data_flows(
        compliant_activity["activity_id"],
        [{"stage": "collection", "source": "web", "destination": "api"}],
    )
    assert flow_map["flow_summary"]["encryption_gaps"] == []


def test_map_data_flows_sets_cross_border_on_activity(engine, compliant_activity):
    activity_id = compliant_activity["activity_id"]
    flow_map = engine.map_data_flows(
        activity_id,
        [{"stage": "sharing", "source": "eu", "destination": "us",
          "cross_border": True, "encryption_in_transit": True}],
    )
    assert flow_map["flow_summary"]["has_cross_border"] is True
    assert engine.activities[activity_id]["cross_border_transfer"] is True


def test_map_data_flows_marks_encryption_when_no_gaps(engine, compliant_activity):
    activity_id = compliant_activity["activity_id"]
    engine.map_data_flows(
        activity_id,
        [{"stage": "storage", "source": "api", "destination": "db",
          "encryption_at_rest": True, "encryption_in_transit": True}],
    )
    activity = engine.activities[activity_id]
    assert activity["encryption_at_rest"] is True
    assert activity["encryption_in_transit"] is True
    assert activity["data_flow_mapped"] is True


def test_render_data_flow_diagram_reports_gaps(engine, compliant_activity, capsys):
    flow_map = engine.map_data_flows(
        compliant_activity["activity_id"],
        [{"stage": "sharing", "source": "api", "destination": "vendor",
          "data_elements": ["name", "email", "ssn", "phone_number"]}],
    )
    engine.render_data_flow_diagram(flow_map)
    out = capsys.readouterr().out
    assert "DATA FLOW DIAGRAM: Payroll processing" in out
    assert "(+1 more)" in out  # only the first three elements are listed
    assert "WARNING: 1 encryption gap(s) detected" in out


# ---------------------------------------------------------------------------
# assess_privacy_risks
# ---------------------------------------------------------------------------

def test_assess_privacy_risks_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.assess_privacy_risks("PA-MISSING")


def test_assess_privacy_risks_clean_activity_has_no_findings(engine, compliant_activity):
    report = engine.assess_privacy_risks(compliant_activity["activity_id"])
    assert report["total_risks"] == 0
    assert report["overall_risk_level"] == "LOW"


def test_assess_privacy_risks_flags_missing_security_controls(engine):
    activity = engine.register_processing_activity(
        name="Leaky store",
        description="stores data unencrypted",
        data_categories=["email"],
        retention_period_days=30,
        dsr_mechanism=True,
        breach_notification_plan=True,
        privacy_notice=True,
        accuracy_measures=True,
    )
    report = engine.assess_privacy_risks(activity["activity_id"])
    assert [r["risk_id"] for r in report["risks"]] == ["RISK-007"]
    assert report["overall_risk_level"] == "CRITICAL"


def test_assess_privacy_risks_flags_inadequate_transfer_destination(engine, compliant_activity):
    activity = engine.activities[compliant_activity["activity_id"]]
    activity["cross_border_transfer"] = True
    activity["transfer_destinations"] = ["RU"]
    report = engine.assess_privacy_risks(activity["activity_id"])
    assert "RISK-003" in [r["risk_id"] for r in report["risks"]]


def test_assess_privacy_risks_allows_adequate_transfer_destination(engine, compliant_activity):
    activity = engine.activities[compliant_activity["activity_id"]]
    activity["cross_border_transfer"] = True
    activity["transfer_destinations"] = ["JP", "GB"]
    report = engine.assess_privacy_risks(activity["activity_id"])
    assert "RISK-003" not in [r["risk_id"] for r in report["risks"]]


def test_assess_privacy_risks_special_category_raises_impact(engine):
    """Special-category data adds +1 impact, capped at 5."""
    baseline = engine.register_processing_activity(
        name="Baseline", description="d", data_categories=["email"],
        retention_period_days=30, encryption_at_rest=True, encryption_in_transit=True,
        breach_notification_plan=True, privacy_notice=True, accuracy_measures=True,
    )
    sensitive = engine.register_processing_activity(
        name="Sensitive", description="d", data_categories=["health_data"],
        legal_basis="explicit_consent",
        retention_period_days=30, encryption_at_rest=True, encryption_in_transit=True,
        breach_notification_plan=True, privacy_notice=True, accuracy_measures=True,
    )

    def dsr_risk(activity):
        report = engine.assess_privacy_risks(activity["activity_id"])
        return next(r for r in report["risks"] if r["risk_id"] == "RISK-005")

    assert dsr_risk(baseline)["impact"] == 4
    assert dsr_risk(sensitive)["impact"] == 5


def test_assess_privacy_risks_high_sensitivity_and_breadth_adjust_scores(engine):
    """High-sensitivity data adds +0.5 impact; >8 categories adds +1 likelihood."""
    activity = engine.register_processing_activity(
        name="Broad and sensitive", description="d",
        data_categories=[
            "ssn", "email", "phone_number", "date_of_birth", "home_address",
            "ip_address", "geolocation", "employee_id", "name",
        ],
        data_minimization_justified=True,
        retention_period_days=30, encryption_at_rest=True, encryption_in_transit=True,
        breach_notification_plan=True, privacy_notice=True, accuracy_measures=True,
    )
    report = engine.assess_privacy_risks(activity["activity_id"])
    dsr = next(r for r in report["risks"] if r["risk_id"] == "RISK-005")
    assert dsr["likelihood"] == 4  # base 3 + 1 for breadth
    assert dsr["impact"] == 4.5  # base 4 + 0.5 for high sensitivity


def test_assess_privacy_risks_sorted_by_score_and_counted(engine):
    activity = engine.register_processing_activity(name="Everything wrong")
    report = engine.assess_privacy_risks(activity["activity_id"])
    scores = [r["risk_score"] for r in report["risks"]]
    assert scores == sorted(scores, reverse=True)
    assert sum(report["risk_count_by_severity"].values()) == report["total_risks"]
    assert engine.activities[activity["activity_id"]]["risk_assessment_completed"] is True


def test_assess_privacy_risks_survives_rule_evaluation_errors(engine, pia_agent, monkeypatch):
    """A rule that raises must be treated as not-triggered, not crash the run."""
    exploding = dict(pia_agent.PRIVACY_RISK_RULES[0])
    exploding["check"] = lambda a: 1 / 0
    monkeypatch.setattr(pia_agent, "PRIVACY_RISK_RULES", [exploding])
    activity = engine.register_processing_activity(name="X")
    assert engine.assess_privacy_risks(activity["activity_id"])["total_risks"] == 0


# ---------------------------------------------------------------------------
# run_screening_checklist
# ---------------------------------------------------------------------------

def test_screening_no_triggers_does_not_require_dpia(engine):
    result = engine.run_screening_checklist()
    assert result["dpia_required"] is False
    assert result["trigger_count"] == 0
    assert "not mandatory" in result["recommendation"]


def test_screening_single_high_impact_criterion_requires_dpia(engine):
    result = engine.run_screening_checklist(large_scale_processing=True)
    assert result["dpia_required"] is True
    assert result["triggers"] == ["large_scale_processing"]


def test_screening_single_low_impact_criterion_does_not_require_dpia(engine):
    assert engine.run_screening_checklist(innovative_technology=True)["dpia_required"] is False


def test_screening_two_low_impact_criteria_require_dpia(engine):
    result = engine.run_screening_checklist(
        innovative_technology=True, systematic_monitoring=True
    )
    assert result["dpia_required"] is True
    assert result["trigger_count"] == 2


# ---------------------------------------------------------------------------
# GDPR / CCPA compliance checks
# ---------------------------------------------------------------------------

def test_check_gdpr_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.check_gdpr_compliance("PA-MISSING")


def test_check_gdpr_score_is_pass_ratio(engine, compliant_activity):
    report = engine.check_gdpr_compliance(compliant_activity["activity_id"])
    assert report["regulation"] == "GDPR"
    assert report["passed"] + report["failed"] == report["total_checks"]
    assert report["compliance_score"] == round(
        report["passed"] / report["total_checks"] * 100, 1
    )
    assert engine.gdpr_reports[compliant_activity["activity_id"]] is report


def test_check_gdpr_empty_activity_scores_lower(engine, compliant_activity):
    empty = engine.register_processing_activity(name="Empty")
    assert (
        engine.check_gdpr_compliance(empty["activity_id"])["compliance_score"]
        < engine.check_gdpr_compliance(compliant_activity["activity_id"])["compliance_score"]
    )


def test_check_gdpr_marks_inapplicable_checks_as_passed(engine):
    """Conditional checks that do not apply count as passed, not failed."""
    activity = engine.register_processing_activity(name="No transfers")
    report = engine.check_gdpr_compliance(activity["activity_id"])
    not_applicable = [f for f in report["findings"] if f["status"] == "NOT_APPLICABLE"]
    assert not_applicable
    assert report["passed"] >= len(not_applicable)


@pytest.mark.parametrize(
    "legal_basis,expected",
    [("contract", "COMPLIANT"), ("because-we-can", "NON_COMPLIANT")],
)
def test_check_gdpr_validates_legal_basis_against_allowed_values(
    engine, legal_basis, expected
):
    activity = engine.register_processing_activity(name="X", legal_basis=legal_basis)
    report = engine.check_gdpr_compliance(activity["activity_id"])
    finding = next(f for f in report["findings"] if f["article"] == "6.1")
    assert finding["status"] == expected


@pytest.mark.parametrize(
    "consent_mechanism,expected",
    [(True, "COMPLIANT"), (False, "NON_COMPLIANT")],
)
def test_check_gdpr_consent_checks_apply_when_basis_is_consent(
    engine, consent_mechanism, expected
):
    kwargs = {"consent_mechanism": True} if consent_mechanism else {}
    activity = engine.register_processing_activity(
        name="X", legal_basis="consent", **kwargs
    )
    report = engine.check_gdpr_compliance(activity["activity_id"])
    finding = next(f for f in report["findings"] if f["article"] == "7.1")
    assert finding["status"] == expected


def test_check_ccpa_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.check_ccpa_compliance("PA-MISSING")


def test_check_ccpa_sets_sensitive_data_flag(engine):
    activity = engine.register_processing_activity(
        name="Sensitive", data_categories=["ssn"]
    )
    engine.check_ccpa_compliance(activity["activity_id"])
    assert engine.activities[activity["activity_id"]]["_has_sensitive_data"] is True


def test_check_ccpa_non_sensitive_flag_is_false(engine):
    activity = engine.register_processing_activity(
        name="Ordinary", data_categories=["name", "job_title"]
    )
    engine.check_ccpa_compliance(activity["activity_id"])
    assert engine.activities[activity["activity_id"]]["_has_sensitive_data"] is False


@pytest.mark.parametrize(
    "sla_days,expected",
    [(30, "COMPLIANT"), (45, "COMPLIANT"), (60, "NON_COMPLIANT"), (None, "NON_COMPLIANT")],
)
def test_check_ccpa_enforces_45_day_response_sla(engine, sla_days, expected):
    kwargs = {} if sla_days is None else {"response_sla_days": sla_days}
    activity = engine.register_processing_activity(name="X", **kwargs)
    report = engine.check_ccpa_compliance(activity["activity_id"])
    finding = next(f for f in report["findings"] if f["section"] == "130.a.2")
    assert finding["status"] == expected


def test_check_ccpa_opt_out_checks_skipped_when_data_is_not_sold(engine):
    activity = engine.register_processing_activity(name="X")
    report = engine.check_ccpa_compliance(activity["activity_id"])
    finding = next(f for f in report["findings"] if f["section"] == "120.a")
    assert finding["status"] == "NOT_APPLICABLE"


@pytest.mark.parametrize(
    "opt_out_mechanism,expected", [(True, "COMPLIANT"), (False, "NON_COMPLIANT")]
)
def test_check_ccpa_opt_out_checks_apply_when_data_is_sold(
    engine, opt_out_mechanism, expected
):
    activity = engine.register_processing_activity(
        name="X", sells_or_shares_data=True, opt_out_mechanism=opt_out_mechanism
    )
    report = engine.check_ccpa_compliance(activity["activity_id"])
    finding = next(f for f in report["findings"] if f["section"] == "120.a")
    assert finding["status"] == expected


def test_check_ccpa_report_totals_are_consistent(engine, compliant_activity):
    report = engine.check_ccpa_compliance(compliant_activity["activity_id"])
    assert report["regulation"] == "CCPA/CPRA"
    assert report["passed"] + report["failed"] == report["total_checks"]
    assert len(report["findings"]) == report["total_checks"]


# ---------------------------------------------------------------------------
# NIST privacy profile
# ---------------------------------------------------------------------------

def test_nist_profile_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.generate_nist_privacy_profile("PA-MISSING")


def test_nist_profile_coverage_zero_for_empty_activity(engine):
    activity = engine.register_processing_activity(name="Empty")
    profile = engine.generate_nist_privacy_profile(activity["activity_id"])
    assert profile["coverage"]["implemented"] == 0
    assert profile["coverage"]["coverage_percentage"] == 0
    assert profile["coverage"]["gaps"] == profile["coverage"]["total_subcategories"]


def test_nist_profile_counts_implemented_subcategories(engine):
    activity = engine.register_processing_activity(
        name="Partially covered",
        encryption_at_rest=True,
        encryption_in_transit=True,
        privacy_notice=True,
    )
    profile = engine.generate_nist_privacy_profile(activity["activity_id"], target_tier="tier_3")
    assert profile["target_tier"] == "tier_3"
    assert profile["coverage"]["implemented"] == 3
    implemented = [
        outcome["subcategory"]
        for outcomes in profile["functions"].values()
        for outcome in outcomes
        if outcome["implemented"]
    ]
    assert set(implemented) == {"PR.DS-P1", "PR.DS-P2", "CM.AW-P1"}


# ---------------------------------------------------------------------------
# Remediation plan
# ---------------------------------------------------------------------------

def test_remediation_plan_empty_without_reports(engine):
    plan = engine.generate_remediation_plan("PA-ANY")
    assert plan["total_actions"] == 0
    assert plan["by_priority"] == {"P1": 0, "P2": 0, "P3": 0, "P4": 0}


def test_remediation_plan_maps_severity_to_priority_and_deadline(engine):
    risk_report = {
        "risks": [
            {"risk_id": "R1", "severity": "MEDIUM", "category": "c",
             "recommended_mitigation": "m", "risk_score": 12},
            {"risk_id": "R2", "severity": "CRITICAL", "category": "c",
             "recommended_mitigation": "m", "risk_score": 25},
        ]
    }
    plan = engine.generate_remediation_plan("PA-1", risk_report=risk_report)
    assert [a["priority"] for a in plan["action_items"]] == ["P1", "P3"]
    assert plan["action_items"][0]["addresses_risks"] == ["R2"]
    assert plan["by_priority"]["P1"] == 1


def test_remediation_plan_includes_only_non_compliant_findings(engine):
    gdpr = {"findings": [
        {"article": "5.1a", "description": "d", "status": "NON_COMPLIANT"},
        {"article": "5.1b", "description": "d", "status": "COMPLIANT"},
    ]}
    ccpa = {"findings": [
        {"section": "1798.100", "description": "d", "status": "NON_COMPLIANT"},
        {"section": "1798.105", "description": "d", "status": "NOT_APPLICABLE"},
    ]}
    plan = engine.generate_remediation_plan("PA-1", gdpr_report=gdpr, ccpa_report=ccpa)
    assert plan["total_actions"] == 2
    assert {a["source"] for a in plan["action_items"]} == {"gdpr_compliance", "ccpa_compliance"}
    assert all(a["priority"] == "P2" for a in plan["action_items"])


# ---------------------------------------------------------------------------
# DPIA report
# ---------------------------------------------------------------------------

def test_generate_dpia_report_unknown_activity_raises(engine):
    with pytest.raises(ValueError, match="not found"):
        engine.generate_dpia_report("PA-MISSING")


def test_generate_dpia_report_writes_json_and_hides_private_fields(
    engine, compliant_activity, tmp_path
):
    activity_id = compliant_activity["activity_id"]
    engine.assess_privacy_risks(activity_id)
    output = tmp_path / "dpia.json"

    report = engine.generate_dpia_report(activity_id, output_path=str(output))

    assert report["organization"] == "Acme Corp"
    assert report["dpo_contact"] == "dpo@acme.example"
    assert report["report_id"].startswith("DPIA-")
    assert report["dpo_sign_off"]["status"] == "pending"
    assert report["risk_assessment"] is not None
    assert not any(k.startswith("_") for k in report["processing_activity"])

    written = json.loads(output.read_text())
    assert written["report_id"] == report["report_id"]


# ---------------------------------------------------------------------------
# main / CLI
# ---------------------------------------------------------------------------

def test_main_screening_action_prints_verdict(pia_agent, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["agent.py", "--action", "screening"])
    pia_agent.main()
    out = capsys.readouterr().out
    assert "DPIA Required: True" in out


def test_main_demo_writes_report(pia_agent, monkeypatch, tmp_path, capsys):
    output = tmp_path / "pia_report.json"
    monkeypatch.setattr(
        sys, "argv",
        ["agent.py", "--action", "demo", "--org", "Demo Corp", "--output", str(output)],
    )
    pia_agent.main()
    out = capsys.readouterr().out
    assert "Registered activity: PA-" in out
    assert "GDPR Compliance Score" in out
    assert "CCPA Compliance Score" in out

    report = json.loads(output.read_text())
    assert report["organization"] == "Demo Corp"
    assert report["risk_assessment"]["total_risks"] > 0


def test_main_unsupported_action_explains_itself(pia_agent, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["agent.py", "--action", "gdpr_check"])
    pia_agent.main()
    assert "requires an activity to be registered first" in capsys.readouterr().out
