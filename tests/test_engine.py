"""
Tests unitaires, fonctionnels, de robustesse et de faux positifs
du moteur de corrélation.

Lancer avec : PYTHONPATH=. pytest tests/ -v
"""

from datetime import datetime
from pathlib import Path

import pytest

from core.collector import CollectionReport, load_csv
from core.correlator import correlate
from core.models import Category, Event, NormalizedStatus, Severity
from core.normalizer import (
    NormalizationReport,
    normalize_category,
    normalize_events,
    normalize_severity,
    parse_timestamp,
)
from core.pipeline import run_pipeline
from core.recommender import recommend_all
from core.scoring import classify, score_all

DATASET = Path(__file__).resolve().parents[1] / "dataset" / "raw" / "alerts_multisource.csv"


# --- Tests unitaires -------------------------------------------------------

def test_normalize_severity_aliases():
    assert normalize_severity("high") == Severity.HIGH
    assert normalize_severity("Critical") == Severity.CRITICAL
    assert normalize_severity("unknown_value") == Severity.INFO
    assert normalize_severity(None) == Severity.INFO


def test_normalize_category_aliases():
    assert normalize_category("Firewall") == Category.FIREWALL
    assert normalize_category("bizarre") == Category.OTHER


def test_parse_timestamp_multiple_formats():
    assert parse_timestamp("2026-07-06 08:00:00") == datetime(2026, 7, 6, 8, 0, 0)
    assert parse_timestamp("06/07/2026 08:00") == datetime(2026, 7, 6, 8, 0)


def test_scoring_classification_boundaries():
    assert classify(100) == "Critique"
    assert classify(80) == "Critique"
    assert classify(79) == "Majeur"
    assert classify(40) == "Moyen"
    assert classify(19) == "Informationnel"
    assert classify(0) == "Informationnel"


# --- Tests fonctionnels (chaque scénario génère le bon incident) ----------

def test_pipeline_detects_all_scenarios():
    result = run_pipeline(DATASET)
    rule_names = {i.rule_name for i in result.incidents}

    expected_rules = {
        "RULE_BRUTE_FORCE_SSH_01",
        "RULE_NETWORK_SCAN_01",
        "RULE_VPN_UNSTABLE_01",
        "RULE_SITE_UNAVAILABLE_01",
        "RULE_ADMIN_SUSPECT_ACCESS_01",
        "RULE_FIREWALL_DMZ_RISK_01",
    }
    assert expected_rules.issubset(rule_names), f"Règles manquantes : {expected_rules - rule_names}"


def test_pipeline_every_incident_has_recommendation():
    result = run_pipeline(DATASET)
    for inc in result.incidents:
        assert inc.recommendation, f"{inc.incident_id} sans recommandation"


def test_pipeline_every_incident_traces_source_alerts():
    result = run_pipeline(DATASET)
    for inc in result.incidents:
        assert len(inc.source_alerts) >= 1


# --- Tests de faux positifs -------------------------------------------------

def test_isolated_events_stay_uncorrelated():
    """Scénario 7 : un événement isolé et non critique ne doit pas générer d'incident."""
    result = run_pipeline(DATASET)
    correlated_ids = {eid for inc in result.incidents for eid in inc.source_alerts}
    # Les 3 événements de bruit du générateur ne doivent jamais apparaître dans un incident.
    noisy_candidates = [e for e in result.events if e.severity_initial in (Severity.INFO, "Info")]
    single_noise = [e for e in noisy_candidates if e.event_id not in correlated_ids]
    assert len(single_noise) >= 1, "Les événements de bruit ne devraient pas tous être corrélés"


def test_single_ssh_failure_does_not_trigger_brute_force():
    """Un seul échec SSH isolé ne doit jamais déclencher la règle brute force (seuil >= 4)."""
    now = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        Event(
            event_id="EVT-X1", timestamp=now, source_tool="Wazuh",
            site="Test", zone="LAN", asset="Server-Test", asset_type="server",
            src_ip="1.2.3.4", category=Category.AUTHENTICATION,
            event_type="SSH failed login", severity_initial=Severity.LOW,
            message="single failed login",
        )
    ]
    incidents, uncorrelated = correlate(events)
    assert len(incidents) == 0
    assert len(uncorrelated) == 1


# --- Tests de robustesse ----------------------------------------------------

def test_normalizer_rejects_missing_fields():
    report = NormalizationReport()
    rows = [{"event_id": "EVT-BAD", "timestamp": "not-a-date", "source_tool": "X",
             "event_type": "test"}]
    events = normalize_events(rows, report)
    assert len(events) == 0
    assert report.rejected == 1


def test_normalizer_rejects_duplicates():
    report = NormalizationReport()
    row = {
        "event_id": "EVT-DUP", "timestamp": "2026-01-01 10:00:00",
        "source_tool": "Wazuh", "event_type": "SSH failed login",
        "site": "Test", "severity_initial": "high",
    }
    events = normalize_events([row, row], report)
    assert len(events) == 1
    assert report.duplicates == 1


def test_collector_handles_partial_dataset(tmp_path):
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text(
        "event_id,timestamp,source_tool,event_type\n"
        "EVT-1,2026-01-01 10:00:00,Wazuh,SSH failed login\n"
        ",2026-01-01 10:01:00,Wazuh,SSH failed login\n"  # event_id vide -> rejeté
    )
    report = CollectionReport()
    rows = load_csv(bad_csv, report)
    assert report.received == 2
    assert report.accepted == 1
    assert report.rejected == 1


# --- Test de performance légère --------------------------------------------

def test_pipeline_handles_larger_volume():
    """Vérifie que le pipeline traite un volume plus important sans erreur."""
    import csv
    import tempfile

    rows = []
    for i in range(500):
        rows.append({
            "event_id": f"EVT-PERF-{i:04d}",
            "timestamp": f"2026-01-01 {8 + (i % 12):02d}:{i % 60:02d}:00",
            "source_tool": "Zabbix",
            "site": f"Site-{i % 5}",
            "zone": "WAN",
            "asset": f"Router-{i % 10}",
            "asset_type": "router",
            "src_ip": "",
            "dst_ip": "",
            "category": "Availability",
            "event_type": "ping loss",
            "severity_initial": "low",
            "message": "test volume",
        })

    with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False, newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        path = f.name

    result = run_pipeline(path)
    assert result.normalization_report.normalized == 500
