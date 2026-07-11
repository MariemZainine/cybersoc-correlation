"""
Recommender - Étape 5 de la chaîne de traitement.

Associe chaque type d'incident à une fiche de recommandation de traitement.
Base minimale de connaissances (6 fiches), extensible en YAML/JSON si besoin.
"""

from __future__ import annotations

from core.models import Incident

KNOWLEDGE_BASE: dict[str, str] = {
    "RULE_BRUTE_FORCE_SSH_01": (
        "Vérifier les logs d'authentification, identifier l'IP source, "
        "contrôler les comptes ciblés, bloquer temporairement l'IP si "
        "nécessaire, renforcer la politique SSH (clé publique, MFA, "
        "limitation de tentatives)."
    ),
    "RULE_NETWORK_SCAN_01": (
        "Analyser la source et les ports ciblés, vérifier la cohérence "
        "avec les règles firewall existantes, comparer avec l'activité "
        "de test autorisée, surveiller une éventuelle récidive."
    ),
    "RULE_VPN_UNSTABLE_01": (
        "Contrôler l'état du tunnel et les phases IPsec, vérifier les "
        "routes, les logs firewall associés, la latence et la perte de "
        "paquets, consulter l'historique du site concerné."
    ),
    "RULE_SITE_UNAVAILABLE_01": (
        "Vérifier la disponibilité de l'équipement, l'alimentation, le "
        "lien de transmission, la latence et les incidents voisins sur "
        "le même site."
    ),
    "RULE_ADMIN_SUSPECT_ACCESS_01": (
        "Vérifier le compte concerné, la source de connexion, l'horaire, "
        "les changements récents, consulter les journaux d'administration "
        "et la politique d'accès en vigueur."
    ),
    "RULE_FIREWALL_DMZ_RISK_01": (
        "Réviser la règle firewall concernée, appliquer le principe de "
        "moindre privilège, activer la journalisation, limiter les flux "
        "DMZ vers LAN et documenter la justification métier."
    ),
}

DEFAULT_RECOMMENDATION = (
    "Aucune règle spécifique associée : analyser manuellement l'incident "
    "et documenter la décision prise."
)


def recommend(incident: Incident) -> Incident:
    incident.recommendation = KNOWLEDGE_BASE.get(
        incident.rule_name, DEFAULT_RECOMMENDATION
    )
    return incident


def recommend_all(incidents: list[Incident]) -> list[Incident]:
    return [recommend(inc) for inc in incidents]
