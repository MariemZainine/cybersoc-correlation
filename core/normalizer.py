"""
Normalizer - Étape 2 de la chaîne de traitement.

Transforme les alertes brutes hétérogènes (dates différentes, criticités
en anglais/français, champs manquants) vers le modèle commun `Event`.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from core.models import Category, Event, NormalizedStatus, SEVERITY_ALIASES, Severity

logger = logging.getLogger("normalizer")

DATE_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%d/%m/%Y %H:%M:%S",
]

CATEGORY_ALIASES = {
    "authentication": Category.AUTHENTICATION,
    "availability": Category.AVAILABILITY,
    "ids": Category.IDS,
    "firewall": Category.FIREWALL,
    "vpn": Category.VPN,
    "system": Category.SYSTEM,
}


class NormalizationReport:
    def __init__(self):
        self.total = 0
        self.normalized = 0
        self.rejected = 0
        self.duplicates = 0
        self.rejected_details: list[str] = []

    def summary(self) -> dict:
        return {
            "total": self.total,
            "normalized": self.normalized,
            "rejected": self.rejected,
            "duplicates": self.duplicates,
        }


def parse_timestamp(raw: str) -> datetime:
    raw = raw.strip()
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    # Dernier recours : ISO format flexible
    return datetime.fromisoformat(raw)


def normalize_severity(raw: str | None) -> Severity:
    if not raw:
        return Severity.INFO
    key = raw.strip().lower()
    return SEVERITY_ALIASES.get(key, Severity.INFO)


def normalize_category(raw: str | None) -> Category:
    if not raw:
        return Category.OTHER
    key = raw.strip().lower()
    return CATEGORY_ALIASES.get(key, Category.OTHER)


def normalize_events(raw_rows: list[dict[str, Any]],
                      report: NormalizationReport | None = None) -> list[Event]:
    report = report or NormalizationReport()
    seen_ids: set[str] = set()
    events: list[Event] = []

    for row in raw_rows:
        report.total += 1
        event_id = (row.get("event_id") or "").strip()

        if event_id in seen_ids:
            report.duplicates += 1
            report.rejected += 1
            report.rejected_details.append(f"{event_id}: doublon")
            continue

        try:
            ts = parse_timestamp(row["timestamp"])
        except Exception as exc:
            report.rejected += 1
            report.rejected_details.append(f"{event_id}: timestamp invalide ({exc})")
            continue

        try:
            event = Event(
                event_id=event_id,
                timestamp=ts,
                source_tool=row.get("source_tool", "Unknown"),
                site=row.get("site") or "Unknown",
                zone=row.get("zone") or "Unknown",
                asset=row.get("asset") or "Unknown",
                asset_type=row.get("asset_type") or "Unknown",
                src_ip=row.get("src_ip") or None,
                dst_ip=row.get("dst_ip") or None,
                category=normalize_category(row.get("category")),
                event_type=row.get("event_type", "Unknown"),
                severity_initial=normalize_severity(row.get("severity_initial")),
                message=row.get("message", ""),
                normalized_status=NormalizedStatus.NORMALIZED,
            )
        except Exception as exc:
            report.rejected += 1
            report.rejected_details.append(f"{event_id}: {exc}")
            logger.warning("Rejet normalisation %s: %s", event_id, exc)
            continue

        seen_ids.add(event_id)
        events.append(event)
        report.normalized += 1

    return events
