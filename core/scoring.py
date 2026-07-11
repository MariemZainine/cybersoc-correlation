"""
Scoring - Étape 4 de la chaîne de traitement.

Calcule un score de criticité explicable (0-100) à partir des composantes
déjà estimées par le correlator (score_breakdown), puis classe l'incident.

Grille (reprise du cahier des charges) :
  - Criticité de l'actif        : 0-25
  - Gravité de l'événement      : 0-25
  - Répétition                  : 0-15
  - Exposition réseau           : 0-15
  - Confirmation multi-source   : 0-20
"""

from __future__ import annotations

from core.models import Incident

MAX_PER_CRITERION = {
    "criticite_actif": 25,
    "gravite_evenement": 25,
    "repetition": 15,
    "exposition_reseau": 15,
    "confirmation_multi_source": 20,
}

THRESHOLDS = [
    (80, "Critique"),
    (60, "Majeur"),
    (40, "Moyen"),
    (20, "Mineur"),
    (0, "Informationnel"),
]


def _clamp_breakdown(breakdown: dict[str, int]) -> dict[str, int]:
    clamped = {}
    for key, max_val in MAX_PER_CRITERION.items():
        val = breakdown.get(key, 0)
        clamped[key] = max(0, min(val, max_val))
    return clamped


def classify(score: int) -> str:
    for threshold, label in THRESHOLDS:
        if score >= threshold:
            return label
    return "Informationnel"


def score_incident(incident: Incident) -> Incident:
    breakdown = _clamp_breakdown(incident.score_breakdown)
    total = sum(breakdown.values())
    incident.score_breakdown = breakdown
    incident.score_total = total
    incident.criticality_class = classify(total)
    incident.status = "Corrélé"
    return incident


def score_all(incidents: list[Incident]) -> list[Incident]:
    return [score_incident(inc) for inc in incidents]
