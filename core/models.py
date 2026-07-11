"""
Modèle commun d'événement pour le moteur de corrélation d'alertes télécom.

Ce module définit le schéma unique vers lequel toutes les alertes
hétérogènes (Zabbix, Wazuh, Snort, Firewall, VPN, logs) sont normalisées.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class NormalizedStatus(str, Enum):
    NEW = "New"
    NORMALIZED = "normalized"
    CORRELATED = "correlated"
    IGNORED = "ignored"
    REJECTED = "rejected"


class Category(str, Enum):
    AUTHENTICATION = "Authentication"
    AVAILABILITY = "Availability"
    IDS = "IDS"
    FIREWALL = "Firewall"
    VPN = "VPN"
    SYSTEM = "System"
    OTHER = "Other"


# Mapping utilisé par le normalizer pour uniformiser des criticités hétérogènes
SEVERITY_ALIASES = {
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "notice": Severity.INFO,
    "low": Severity.LOW,
    "warning": Severity.LOW,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "major": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "emergency": Severity.CRITICAL,
}


class Event(BaseModel):
    """Événement normalisé - format pivot unique du moteur."""

    event_id: str
    timestamp: datetime
    source_tool: str
    site: str = "Unknown"
    zone: str = "Unknown"          # LAN, DMZ, VPN, WAN, Admin
    asset: str = "Unknown"
    asset_type: str = "Unknown"    # firewall, router, server, vpn, service
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    category: Category = Category.OTHER
    event_type: str
    severity_initial: Severity = Severity.INFO
    message: str = ""
    normalized_status: NormalizedStatus = NormalizedStatus.NEW

    model_config = ConfigDict(use_enum_values=True)

    @field_validator("event_id")
    @classmethod
    def event_id_not_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("event_id ne peut pas être vide")
        return v.strip()


class SourceAlert(Event):
    """Alerte source référencée dans un incident corrélé (vue allégée)."""
    pass


class Incident(BaseModel):
    """Incident produit par le moteur de corrélation."""

    incident_id: str
    rule_name: str
    incident_type: str
    detected_at: datetime
    site: str
    asset: str
    category: str
    source_alerts: list[str] = Field(default_factory=list)  # event_id des alertes sources
    sources_tools: list[str] = Field(default_factory=list)  # outils impliqués (multi-source)
    score_breakdown: dict = Field(default_factory=dict)
    score_total: int = 0
    criticality_class: str = "Informationnel"
    status: str = "Nouveau"  # Nouveau, Corrélé, Confirmé, Faux positif
    recommendation: str = ""
