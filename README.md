# Moteur intelligent de corrélation des alertes réseau et sécurité — SOTETEL

Prototype de SOC augmenté : centralise, normalise, corrèle, priorise et
documente des alertes réseau/sécurité issues de plusieurs sources
simulées (supervision, SIEM, IDS/IPS, firewall, VPN, logs).

> ⚠️ Prototype de mini-projet (stage 45 jours). Fonctionne uniquement sur
> données simulées/contrôlées. Aucune action automatique sur infrastructure
> réelle, aucune donnée de production.

## 1. Installation

```bash
python3 -m venv venv
source venv/bin/activate          # Windows : venv\Scripts\activate
pip install -r requirements.txt
```

## 2. Générer le jeu de données de test

```bash
PYTHONPATH=. python3 dataset/generated/generate_scenarios.py
```

Génère `dataset/raw/alerts_multisource.csv` (33 événements couvrant les
7 scénarios : brute force SSH, scan réseau, VPN instable, site wireless
indisponible, accès admin suspect, risque firewall/DMZ, bruit informationnel).

## 3. Lancer le pipeline en ligne de commande

```bash
PYTHONPATH=. python3 core/pipeline.py
```

Affiche le résumé de collecte, normalisation, et la liste des incidents
corrélés avec leur score et leur criticité.

## 4. Lancer le dashboard

```bash
PYTHONPATH=. streamlit run dashboard/app.py
```

Ouvre un cockpit SOC : KPI, filtres (site/criticité), tableau des
incidents, vue détail (alertes sources, règle, score justifié).

## 5. Générer le rapport Word

```bash
PYTHONPATH=. python3 reports/generator.py
```

Produit `reports/rapport_incidents.docx` : résumé exécutif, synthèse
technique, incidents prioritaires avec recommandations, qualité de
détection, limites, perspectives.

## 6. Lancer les tests

```bash
PYTHONPATH=. pytest tests/ -v
```

13 tests : unitaires (normalisation, scoring), fonctionnels (les 6
règles se déclenchent), faux positifs (bruit isolé et échec SSH unique
ne déclenchent rien), robustesse (champs manquants, doublons), volume
(500 événements).

## 7. Architecture

Voir `docs/architecture.md`.

## 8. Structure du repo

```
core/          modèle, collecte, normalisation, corrélation, scoring, recommandations, pipeline
rules/         documentation des règles de corrélation (rules.yaml)
dataset/       données simulées (raw) + générateur (generated)
dashboard/     interface Streamlit
reports/       génération du rapport Word
tests/         suite de tests pytest
docs/          documentation technique
```
