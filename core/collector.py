"""
Collecteur d'alertes - Étape 1 de la chaîne de traitement.

Rôle : importer des alertes brutes depuis CSV/JSON, contrôler le format
minimal, et transmettre les lignes valides au normalizer. Ne bloque jamais
tout le traitement pour une ligne invalide : elle est isolée et journalisée.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("collector")

REQUIRED_RAW_FIELDS = {"event_id", "timestamp", "source_tool", "event_type"}


class CollectionReport:
    def __init__(self):
        self.received = 0
        self.accepted = 0
        self.rejected = 0
        self.rejected_rows: list[dict] = []

    def summary(self) -> dict:
        return {
            "received": self.received,
            "accepted": self.accepted,
            "rejected": self.rejected,
        }


def _validate_row(row: dict) -> bool:
    missing = REQUIRED_RAW_FIELDS - row.keys()
    if missing:
        return False
    if not row.get("event_id") or not row.get("timestamp") or not row.get("event_type"):
        return False
    return True


def load_csv(path: str | Path, report: CollectionReport | None = None) -> list[dict[str, Any]]:
    report = report or CollectionReport()
    path = Path(path)
    valid_rows = []

    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            report.received += 1
            if _validate_row(row):
                valid_rows.append(row)
                report.accepted += 1
            else:
                report.rejected += 1
                report.rejected_rows.append(row)
                logger.warning("Ligne rejetée (champs manquants) : %s", row.get("event_id"))

    return valid_rows


def load_json(path: str | Path, report: CollectionReport | None = None) -> list[dict[str, Any]]:
    report = report or CollectionReport()
    path = Path(path)

    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict):
        data = data.get("events", [data])

    valid_rows = []
    for row in data:
        report.received += 1
        if _validate_row(row):
            valid_rows.append(row)
            report.accepted += 1
        else:
            report.rejected += 1
            report.rejected_rows.append(row)
            logger.warning("Ligne rejetée (champs manquants) : %s", row.get("event_id"))

    return valid_rows


def load_alerts(path: str | Path, report: CollectionReport | None = None) -> list[dict[str, Any]]:
    """Point d'entrée unique : détecte le format via l'extension."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        return load_csv(path, report)
    if path.suffix.lower() == ".json":
        return load_json(path, report)
    raise ValueError(f"Format non supporté : {path.suffix}")
