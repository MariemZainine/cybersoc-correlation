# Architecture technique — Moteur de corrélation d'alertes SOTETEL

## 1. Chaîne de traitement

```
Sources d'alertes (CSV/JSON simulés)
        │
        ▼
  core/collector.py       → import, validation des champs obligatoires
        │
        ▼
  core/normalizer.py      → uniformisation (dates, criticités, catégories),
        │                    déduplication, modèle Event (core/models.py)
        ▼
  core/correlator.py      → 6 règles (rules/rules.yaml) : brute force SSH,
        │                    scan réseau, VPN instable, site indisponible,
        │                    accès admin suspect, risque firewall/DMZ
        ▼
  core/scoring.py         → score 0-100 sur 5 critères, classe de criticité
        │
        ▼
  core/recommender.py     → fiche de recommandation par type d'incident
        │
        ├──────────────► dashboard/app.py     (Streamlit, vue temps réel)
        └──────────────► reports/generator.py (rapport Word)
```

`core/pipeline.py` orchestre les 5 étapes et sert de point d'entrée
unique pour le dashboard, le rapport, et la ligne de commande.

## 2. Modèle de données (core/models.py)

- `Event` : événement normalisé (schéma pivot), voir cahier des charges §10.
- `Incident` : sortie du correlator + scoring + recommender. Conserve la
  liste des `event_id` sources pour garantir l'explicabilité (traçabilité
  complète depuis un incident jusqu'aux alertes brutes qui l'ont produit).

## 3. Principe d'explicabilité

Chaque incident expose :
- la règle exacte qui l'a déclenché (`rule_name`),
- les alertes sources (`source_alerts`),
- le détail du score par critère (`score_breakdown`),
- une recommandation associée.

Aucun score n'est une boîte noire : la somme des composantes est toujours
vérifiable manuellement.

## 4. Règles de corrélation

Documentées de façon standardisée dans `rules/rules.yaml` (nom, objectif,
sources, conditions, fenêtre temporelle, score ajouté, incident généré,
cas de test, limites connues). La logique exécutable correspondante est
dans `core/correlator.py`, une fonction par règle, toutes agrégées dans
`ALL_RULES`.

Pour ajouter une règle : écrire une fonction `rule_xxx(events) -> list[Incident]`
suivant le même patron, l'ajouter à `ALL_RULES`, documenter l'entrée
correspondante dans `rules.yaml`, et ajouter un cas de test dans
`tests/test_engine.py`.

## 5. Choix techniques

| Besoin | Choix | Justification |
|---|---|---|
| Modèle de données | Pydantic | Validation stricte, erreurs explicites, sérialisation facile |
| Traitement | Python natif + collections | Suffisant pour le volume du prototype (pas besoin de Spark/Kafka) |
| Dashboard | Streamlit | Développement rapide, suffisant pour un prototype de 45 jours |
| Rapport | python-docx | Cohérent avec les livrables attendus (Word), s'intègre au pipeline |
| Règles | Fonctions Python + documentation YAML | Explicabilité du code + documentation lisible séparée |

## 6. Limites connues

- Toutes les règles utilisent des seuils fixes (ex. ≥4 échecs SSH) : pas
  d'apprentissage automatique dans cette version.
- Le dataset est simulé ; aucune connexion réelle à Wazuh/Zabbix/Snort.
- Pas de persistance (SQLite) dans cette version — chaque exécution relit
  le CSV. Extension possible : stocker les incidents en base pour un
  historique inter-sessions.

## 7. Évolutions possibles

- Lecture directe des exports API Wazuh/Zabbix/Snort au lieu de CSV statiques.
- Passage des règles à un moteur générique piloté entièrement par
  `rules.yaml` (actuellement documentation + implémentation séparées).
- Ajout d'un module de pondération dynamique (apprentissage léger) pour
  ajuster automatiquement les scores selon le taux de faux positifs observé.
- Intégration n8n pour la notification automatique des incidents Critique/Majeur.
