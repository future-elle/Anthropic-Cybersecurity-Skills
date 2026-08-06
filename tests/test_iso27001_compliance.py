"""Unit tests for the ISO 27001 ISMS compliance manager.

Covers
``skills/implementing-iso-27001-information-security-management/scripts/process.py``.
"""
import csv
import json

import pytest


@pytest.fixture
def manager(iso27001_process, tmp_path):
    return iso27001_process.ISO27001ComplianceManager(output_dir=str(tmp_path / "out"))


def sample_risk(**overrides):
    risk = {
        "risk_id": "RISK-001",
        "asset": "Customer Database",
        "threat": "SQL Injection",
        "vulnerability": "Unparameterized queries",
        "likelihood": 4,
        "impact": 5,
    }
    risk.update(overrides)
    return risk


def sample_finding(**overrides):
    finding = {
        "finding_id": "FIND-001",
        "clause_or_control": "A.5.7",
        "finding_type": "Minor NCR",
        "description": "Threat intelligence not documented",
        "evidence": "No procedure found",
    }
    finding.update(overrides)
    return finding


# ---------------------------------------------------------------------------
# RiskEntry scoring
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "likelihood,impact,expected",
    [
        (5, 5, "Critical"),   # 25
        (4, 5, "Critical"),   # 20
        (4, 4, "High"),       # 16
        (3, 5, "High"),       # 15
        (2, 4, "Medium"),     # 8
        (5, 2, "Medium"),     # 10
        (2, 2, "Low"),        # 4
        (1, 3, "Negligible"), # 3
        (1, 1, "Negligible"), # 1
    ],
)
def test_risk_entry_derives_risk_level_from_score(
    iso27001_process, likelihood, impact, expected
):
    entry = iso27001_process.RiskEntry(
        **sample_risk(likelihood=likelihood, impact=impact)
    )
    assert entry.risk_level == expected


def test_risk_entry_defaults(iso27001_process):
    entry = iso27001_process.RiskEntry(**sample_risk())
    assert entry.status == "Open"
    assert entry.existing_controls == []
    assert entry.treatment_controls == []


def test_risk_entries_do_not_share_mutable_defaults(iso27001_process):
    first = iso27001_process.RiskEntry(**sample_risk())
    second = iso27001_process.RiskEntry(**sample_risk(risk_id="RISK-002"))
    first.existing_controls.append("WAF")
    assert second.existing_controls == []


# ---------------------------------------------------------------------------
# Control catalog
# ---------------------------------------------------------------------------

def test_annex_a_catalog_has_93_controls(iso27001_process):
    assert len(iso27001_process.ANNEX_A_CONTROLS) == 93


def test_annex_a_categories_are_known(iso27001_process):
    categories = {c["category"] for c in iso27001_process.ANNEX_A_CONTROLS.values()}
    assert categories == {"Organizational", "People", "Physical", "Technological"}


# ---------------------------------------------------------------------------
# Gap analysis
# ---------------------------------------------------------------------------

def test_perform_gap_analysis_writes_report(manager, iso27001_process, capsys):
    results = manager.perform_gap_analysis()
    capsys.readouterr()

    assert results["total_controls"] == 93
    assert results["summary"]["controls_needing_implementation"] == 93
    assert results["summary"]["compliance_percentage"] == 0.0
    assert results["summary"]["new_2022_controls"] == sum(
        1 for c in iso27001_process.ANNEX_A_CONTROLS.values() if c.get("new")
    )

    written = json.loads((manager.output_dir / "gap_analysis_report.json").read_text())
    assert written["total_controls"] == 93


def test_perform_gap_analysis_prioritizes_new_2022_controls(manager, capsys):
    results = manager.perform_gap_analysis()
    capsys.readouterr()
    assert results["controls"]["A.5.7"]["priority"] == "High"   # new in 2022
    assert results["controls"]["A.5.1"]["priority"] == "Medium"


def test_perform_gap_analysis_category_totals_sum_to_all_controls(manager, capsys):
    results = manager.perform_gap_analysis()
    capsys.readouterr()
    assert sum(c["total"] for c in results["categories"].values()) == 93
    assert all(c["total"] == c["not_implemented"] for c in results["categories"].values())


# ---------------------------------------------------------------------------
# Risk register
# ---------------------------------------------------------------------------

def test_create_risk_register_persists_entries(manager, capsys):
    entries = manager.create_risk_register(
        [sample_risk(), sample_risk(risk_id="RISK-002", likelihood=1, impact=1)]
    )
    capsys.readouterr()

    assert [e.risk_id for e in entries] == ["RISK-001", "RISK-002"]
    assert [e.risk_level for e in entries] == ["Critical", "Negligible"]

    written = json.loads((manager.output_dir / "risk_register.json").read_text())
    assert [r["risk_id"] for r in written] == ["RISK-001", "RISK-002"]
    assert written[0]["risk_level"] == "Critical"


def test_create_risk_register_appends_across_calls(manager, capsys):
    manager.create_risk_register([sample_risk()])
    entries = manager.create_risk_register([sample_risk(risk_id="RISK-002")])
    capsys.readouterr()
    assert len(entries) == 2


def test_create_risk_register_prints_summary(manager, capsys):
    manager.create_risk_register([sample_risk()])
    out = capsys.readouterr().out
    assert "[RISK-001] Customer Database" in out
    assert "Score: 4 x 5 = 20" in out
    assert "Critical: 1" in out


# ---------------------------------------------------------------------------
# Statement of Applicability
# ---------------------------------------------------------------------------

def test_generate_soa_defaults_all_controls_applicable(manager, capsys):
    entries = manager.generate_soa()
    out = capsys.readouterr().out

    assert len(entries) == 93
    assert all(e.applicable for e in entries)
    assert all(e.implementation_status == "Not Implemented" for e in entries)
    assert "Compliance Rate: 0.0%" in out


def test_generate_soa_honours_control_assessments(manager, capsys):
    entries = manager.generate_soa({
        "A.5.1": {"status": "Fully Implemented", "owner": "CISO",
                  "linked_risks": ["RISK-001"], "evidence": "POL-001"},
        "A.7.4": {"applicable": False, "justification": "No physical offices"},
    })
    out = capsys.readouterr().out

    by_id = {e.control_id: e for e in entries}
    assert by_id["A.5.1"].implementation_status == "Fully Implemented"
    assert by_id["A.5.1"].control_owner == "CISO"
    assert by_id["A.7.4"].applicable is False
    assert by_id["A.7.4"].justification == "No physical offices"
    assert "Applicable: 92" in out
    assert "Not Applicable: 1" in out
    assert "Compliance Rate: 1.1%" in out


def test_generate_soa_writes_json_and_csv(manager, capsys):
    manager.generate_soa({"A.5.1": {"linked_risks": ["RISK-001", "RISK-002"]}})
    capsys.readouterr()

    written = json.loads((manager.output_dir / "statement_of_applicability.json").read_text())
    assert len(written) == 93

    with open(manager.output_dir / "soa_report.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 93
    assert rows[0]["Control ID"] == "A.5.1"
    assert rows[0]["Applicable"] == "Yes"
    assert rows[0]["Linked Risks"] == "RISK-001; RISK-002"
    assert {r["Control ID"]: r["New in 2022"] for r in rows}["A.5.7"] == "Yes"


# ---------------------------------------------------------------------------
# Audit readiness
# ---------------------------------------------------------------------------

def test_check_audit_readiness_on_empty_isms(manager, capsys):
    report = manager.check_audit_readiness()
    out = capsys.readouterr().out

    assert report["passed"] == 0
    assert report["readiness_percentage"] == 0
    assert "WARNING: Readiness below 80%" in out
    assert json.loads((manager.output_dir / "audit_readiness_report.json").read_text())


def test_check_audit_readiness_credits_existing_artifacts(manager, capsys):
    manager.create_risk_register([sample_risk()])
    manager.generate_soa()
    report = manager.check_audit_readiness()
    capsys.readouterr()

    docs = report["checks"]["mandatory_documents"]
    assert docs["Statement of Applicability (Clause 6.1.3)"] is True
    assert docs["Risk Assessment Report (Clause 8.2)"] is True
    assert report["checks"]["process_checks"][
        "Risk assessment completed within last 12 months"
    ] is True
    assert report["passed"] == 3


def test_check_audit_readiness_caps_out_at_three_auto_checks(manager, capsys):
    """Only 3 of the 24 checks can be satisfied automatically; the rest are manual."""
    manager.create_risk_register([sample_risk()])
    manager.generate_soa()
    report = manager.check_audit_readiness()
    capsys.readouterr()
    assert (report["passed"], report["total"]) == (3, 24)
    assert report["readiness_percentage"] == pytest.approx(12.5)


# ---------------------------------------------------------------------------
# Audit findings
# ---------------------------------------------------------------------------

def test_track_audit_findings_persists_and_summarizes(manager, capsys):
    findings = manager.track_audit_findings([
        sample_finding(),
        sample_finding(finding_id="FIND-002", finding_type="Major NCR", status="Closed"),
    ])
    out = capsys.readouterr().out

    assert [f.finding_id for f in findings] == ["FIND-001", "FIND-002"]
    assert "Minor NCR: 1" in out
    assert "Major NCR: 1" in out
    assert "Open Findings: 1" in out

    written = json.loads((manager.output_dir / "audit_findings.json").read_text())
    assert [f["finding_id"] for f in written] == ["FIND-001", "FIND-002"]


def test_track_audit_findings_defaults_to_open(manager, capsys):
    findings = manager.track_audit_findings([sample_finding()])
    capsys.readouterr()
    assert findings[0].status == "Open"
    assert findings[0].closure_date == ""


# ---------------------------------------------------------------------------
# Compliance dashboard
# ---------------------------------------------------------------------------

def test_dashboard_on_empty_isms(manager, capsys):
    dashboard = manager.generate_compliance_dashboard()
    capsys.readouterr()
    assert dashboard["risk_register"]["total_risks"] == 0
    assert dashboard["soa"]["compliance_rate"] == "N/A"
    assert dashboard["audit_findings"]["total"] == 0


def test_dashboard_aggregates_all_sections(manager, iso27001_process, capsys):
    manager.create_risk_register([
        sample_risk(treatment=iso27001_process.RiskTreatment.MITIGATE.value),
        sample_risk(risk_id="RISK-002", likelihood=1, impact=1,
                    treatment=iso27001_process.RiskTreatment.ACCEPT.value,
                    status="Closed"),
    ])
    manager.generate_soa({
        "A.5.1": {"status": "Fully Implemented"},
        "A.5.2": {"status": "Partially Implemented"},
        "A.7.4": {"applicable": False},
    })
    manager.track_audit_findings([
        sample_finding(),
        sample_finding(finding_id="FIND-002", finding_type="Major NCR", status="Closed"),
    ])

    dashboard = manager.generate_compliance_dashboard()
    capsys.readouterr()

    assert dashboard["risk_register"]["total_risks"] == 2
    assert dashboard["risk_register"]["open_risks"] == 1
    assert dashboard["risk_register"]["by_level"] == {"Critical": 1, "Negligible": 1}
    assert dashboard["risk_register"]["by_treatment"] == {"Mitigate": 1, "Accept": 1}

    assert dashboard["soa"]["applicable"] == 92
    assert dashboard["soa"]["fully_implemented"] == 1
    assert dashboard["soa"]["partially_implemented"] == 1
    assert dashboard["soa"]["not_implemented"] == 90
    assert dashboard["soa"]["compliance_rate"] == "1.1%"

    assert dashboard["audit_findings"] == {
        "total": 2, "open": 1, "major_ncrs": 1, "minor_ncrs": 1,
    }

    written = json.loads((manager.output_dir / "compliance_dashboard.json").read_text())
    assert written["soa"]["compliance_rate"] == "1.1%"


def test_dashboard_skips_treatment_breakdown_when_untreated(manager, capsys):
    manager.create_risk_register([sample_risk()])
    dashboard = manager.generate_compliance_dashboard()
    capsys.readouterr()
    assert dashboard["risk_register"]["by_treatment"] == {}


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def test_main_runs_full_assessment(iso27001_process, monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    iso27001_process.main()
    out = capsys.readouterr().out

    assert "ISO 27001 COMPLIANCE ASSESSMENT COMPLETE" in out
    output_dir = tmp_path / "iso27001_output"
    assert {p.name for p in output_dir.iterdir()} == {
        "gap_analysis_report.json",
        "risk_register.json",
        "statement_of_applicability.json",
        "soa_report.csv",
        "audit_readiness_report.json",
        "audit_findings.json",
        "compliance_dashboard.json",
    }
    dashboard = json.loads((output_dir / "compliance_dashboard.json").read_text())
    assert dashboard["risk_register"]["total_risks"] == 5
    assert dashboard["audit_findings"]["total"] == 2
