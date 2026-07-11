"""
Pipeline complet du moteur de corrélation.

Sources -> Collecte -> Normalisation -> Corrélation -> Scoring ->
Recommandations -> (Dashboard / Reporting)

Ce module est le point d'entrée utilisé à la fois par le dashboard
Streamlit et par le générateur de rapport.
"""

from __future__ import annotations

from pathlib import Path

from core.collector import CollectionReport, load_alerts
from core.correlator import correlate
from core.models import Event, Incident
from core.normalizer import NormalizationReport, normalize_events
from core.recommender import recommend_all
from core.scoring import score_all


class PipelineResult:
    def __init__(self):
        self.collection_report: CollectionReport | None = None
        self.normalization_report: NormalizationReport | None = None
        self.events: list[Event] = []
        self.incidents: list[Incident] = []
        self.uncorrelated: list[Event] = []


def run_pipeline(dataset_path: str | Path) -> PipelineResult:
    result = PipelineResult()

    # 1. Collecte
    collection_report = CollectionReport()
    raw_rows = load_alerts(dataset_path, collection_report)
    result.collection_report = collection_report

    # 2. Normalisation
    normalization_report = NormalizationReport()
    events = normalize_events(raw_rows, normalization_report)
    result.normalization_report = normalization_report
    result.events = events

    # 3. Corrélation
    incidents, uncorrelated = correlate(events)
    result.uncorrelated = uncorrelated

    # 4. Scoring
    incidents = score_all(incidents)

    # 5. Recommandations
    incidents = recommend_all(incidents)

    # Tri par score décroissant
    incidents.sort(key=lambda i: i.score_total, reverse=True)
    result.incidents = incidents

    return result


if __name__ == "__main__":
    default_path = Path(__file__).resolve().parents[1] / "dataset" / "raw" / "alerts_multisource.csv"
    res = run_pipeline(default_path)

    print("=== Collecte ===")
    print(res.collection_report.summary())
    print("\n=== Normalisation ===")
    print(res.normalization_report.summary())
    print(f"\n=== Corrélation : {len(res.incidents)} incident(s) détecté(s) ===")
    for inc in res.incidents:
        print(f"[{inc.criticality_class:>15}] {inc.incident_id} - {inc.incident_type} "
              f"(score={inc.score_total}, règle={inc.rule_name}, "
              f"alertes={len(inc.source_alerts)})")
    print(f"\nAlertes non corrélées (restent informationnelles) : {len(res.uncorrelated)}")
