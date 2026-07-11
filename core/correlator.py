"""
Correlator - Étape 3 de la chaîne de traitement.

Applique des règles de corrélation multi-dimensionnelles (temporelle,
par source IP, par actif, par site, multi-source) pour regrouper des
événements normalisés en incidents. Chaque règle est documentée dans
rules/rules.yaml.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from itertools import count

from core.models import Event, Incident

_incident_counter = count(1)


def _new_incident_id() -> str:
    return f"INC-{next(_incident_counter):04d}"


def _within_window(events: list[Event], minutes: int) -> bool:
    if len(events) < 2:
        return True
    times = sorted(e.timestamp for e in events)
    return (times[-1] - times[0]) <= timedelta(minutes=minutes)


def _make_incident(rule_name: str, incident_type: str, events: list[Event],
                    breakdown: dict[str, int]) -> Incident:
    events_sorted = sorted(events, key=lambda e: e.timestamp)
    tools = sorted({e.source_tool for e in events})
    return Incident(
        incident_id=_new_incident_id(),
        rule_name=rule_name,
        incident_type=incident_type,
        detected_at=events_sorted[-1].timestamp,
        site=events_sorted[-1].site,
        asset=events_sorted[-1].asset,
        category=events_sorted[-1].category,
        source_alerts=[e.event_id for e in events_sorted],
        sources_tools=tools,
        score_breakdown=breakdown,
    )


# ---------------------------------------------------------------------------
# RULE_BRUTE_FORCE_SSH_01
# ---------------------------------------------------------------------------
def rule_brute_force_ssh(events: list[Event]) -> list[Incident]:
    incidents = []
    by_ip_asset: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type.lower().startswith("ssh failed") and e.src_ip:
            by_ip_asset[(e.src_ip, e.asset)].append(e)

    for (ip, asset), grp in by_ip_asset.items():
        if len(grp) >= 4 and _within_window(grp, 10):
            firewall_confirms = [
                e for e in events
                if e.source_tool.lower() == "firewall" and e.src_ip == ip
            ]
            all_events = grp + firewall_confirms
            breakdown = {
                "criticite_actif": 15,
                "gravite_evenement": 25,
                "repetition": 15,
                "exposition_reseau": 10,
                "confirmation_multi_source": 20 if firewall_confirms else 0,
            }
            incidents.append(_make_incident(
                "RULE_BRUTE_FORCE_SSH_01",
                "Suspicion d'attaque brute force SSH",
                all_events, breakdown,
            ))
    return incidents


# ---------------------------------------------------------------------------
# RULE_NETWORK_SCAN_01
# ---------------------------------------------------------------------------
def rule_network_scan(events: list[Event]) -> list[Incident]:
    incidents = []
    ids_events = [e for e in events if e.category == "IDS" and e.src_ip]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in ids_events:
        by_ip[e.src_ip].append(e)

    for ip, grp in by_ip.items():
        distinct_msgs = {e.message for e in grp}
        if len(grp) >= 3 and _within_window(grp, 15):
            fw_confirms = [
                e for e in events
                if e.source_tool.lower() == "firewall" and e.src_ip == ip
            ]
            all_events = grp + fw_confirms
            breakdown = {
                "criticite_actif": 10,
                "gravite_evenement": 20,
                "repetition": 15,
                "exposition_reseau": 15,
                "confirmation_multi_source": 20 if fw_confirms else 0,
            }
            incidents.append(_make_incident(
                "RULE_NETWORK_SCAN_01",
                "Scan ou reconnaissance réseau",
                all_events, breakdown,
            ))
    return incidents


# ---------------------------------------------------------------------------
# RULE_VPN_UNSTABLE_01
# ---------------------------------------------------------------------------
def rule_vpn_unstable(events: list[Event]) -> list[Incident]:
    incidents = []
    vpn_events = [e for e in events if e.category == "VPN"]
    by_asset: dict[str, list[Event]] = defaultdict(list)
    for e in vpn_events:
        by_asset[e.asset].append(e)

    for asset, grp in by_asset.items():
        downs = [e for e in grp if "down" in e.event_type.lower()]
        if len(downs) >= 2 and _within_window(grp, 20):
            related = [
                e for e in events
                if e.asset == asset or (
                    e.category == "Availability" and e.site == grp[0].site
                    and "packet loss" in e.event_type.lower()
                )
            ]
            all_events = list({e.event_id: e for e in grp + related}.values())
            tools = {e.source_tool for e in all_events}
            breakdown = {
                "criticite_actif": 20,
                "gravite_evenement": 20,
                "repetition": 15,
                "exposition_reseau": 5,
                "confirmation_multi_source": 15 if len(tools) > 1 else 0,
            }
            incidents.append(_make_incident(
                "RULE_VPN_UNSTABLE_01",
                "Instabilité VPN / incident de liaison",
                all_events, breakdown,
            ))
    return incidents


# ---------------------------------------------------------------------------
# RULE_SITE_UNAVAILABLE_01
# ---------------------------------------------------------------------------
def rule_site_unavailable(events: list[Event]) -> list[Incident]:
    incidents = []
    avail_events = [
        e for e in events
        if e.category == "Availability"
        and ("down" in e.event_type.lower() or "latency" in e.event_type.lower())
    ]
    by_site: dict[str, list[Event]] = defaultdict(list)
    for e in avail_events:
        by_site[e.site].append(e)

    for site, grp in by_site.items():
        if len(grp) >= 2 and _within_window(grp, 15):
            breakdown = {
                "criticite_actif": 25,
                "gravite_evenement": 20,
                "repetition": 10,
                "exposition_reseau": 0,
                "confirmation_multi_source": 0,
            }
            incidents.append(_make_incident(
                "RULE_SITE_UNAVAILABLE_01",
                "Incident de disponibilité site",
                grp, breakdown,
            ))
    return incidents


# ---------------------------------------------------------------------------
# RULE_ADMIN_SUSPECT_ACCESS_01
# ---------------------------------------------------------------------------
ATYPICAL_HOURS = set(range(0, 6)) | {22, 23}


def rule_admin_suspect_access(events: list[Event]) -> list[Incident]:
    incidents = []
    admin_events = [
        e for e in events
        if "admin" in (e.asset.lower() + e.message.lower())
        and e.category == "Authentication"
    ]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in admin_events:
        if e.src_ip:
            by_ip[e.src_ip].append(e)

    for ip, grp in by_ip.items():
        success = [e for e in grp if "successful" in e.event_type.lower()]
        failed = [e for e in grp if "failed" in e.event_type.lower()]
        atypical = [e for e in success if e.timestamp.hour in ATYPICAL_HOURS]
        if success and (failed or atypical):
            all_events = grp
            breakdown = {
                "criticite_actif": 20,
                "gravite_evenement": 25,
                "repetition": 5 if failed else 0,
                "exposition_reseau": 15,
                "confirmation_multi_source": 0,
            }
            incidents.append(_make_incident(
                "RULE_ADMIN_SUSPECT_ACCESS_01",
                "Suspicion d'accès non autorisé",
                all_events, breakdown,
            ))
    return incidents


# ---------------------------------------------------------------------------
# RULE_FIREWALL_DMZ_RISK_01
# ---------------------------------------------------------------------------
def rule_firewall_dmz_risk(events: list[Event]) -> list[Incident]:
    incidents = []
    fw_events = [
        e for e in events
        if e.category == "Firewall" and e.zone == "DMZ" and e.event_type.lower() == "allow"
    ]
    by_asset: dict[str, list[Event]] = defaultdict(list)
    for e in fw_events:
        by_asset[e.asset].append(e)

    for asset, grp in by_asset.items():
        if len(grp) >= 4 and _within_window(grp, 30):
            breakdown = {
                "criticite_actif": 15,
                "gravite_evenement": 10,
                "repetition": 15,
                "exposition_reseau": 15,
                "confirmation_multi_source": 0,
            }
            incidents.append(_make_incident(
                "RULE_FIREWALL_DMZ_RISK_01",
                "Risque firewall / exposition DMZ",
                grp, breakdown,
            ))
    return incidents


ALL_RULES = [
    rule_brute_force_ssh,
    rule_network_scan,
    rule_vpn_unstable,
    rule_site_unavailable,
    rule_admin_suspect_access,
    rule_firewall_dmz_risk,
]


def correlate(events: list[Event]) -> tuple[list[Incident], list[Event]]:
    """
    Applique toutes les règles.
    Retourne (incidents, alertes_non_correlees).
    """
    all_incidents: list[Incident] = []
    correlated_ids: set[str] = set()

    for rule_fn in ALL_RULES:
        incidents = rule_fn(events)
        all_incidents.extend(incidents)
        for inc in incidents:
            correlated_ids.update(inc.source_alerts)

    uncorrelated = [e for e in events if e.event_id not in correlated_ids]
    return all_incidents, uncorrelated
