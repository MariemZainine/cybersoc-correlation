"""
Dashboard du moteur de corrélation - vue "cockpit SOC télécom".

Lancer avec :
    PYTHONPATH=. streamlit run dashboard/app.py
"""

import sys
from pathlib import Path

# Permet de lancer directement `streamlit run dashboard/app.py`
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from core.pipeline import run_pipeline

st.set_page_config(page_title="CyberSOC - Corrélation d'alertes", layout="wide")

DATASET_PATH = Path(__file__).resolve().parents[1] / "dataset" / "raw" / "alerts_multisource.csv"

st.title("🛰️ Moteur de corrélation d'alertes réseau & sécurité — SOTETEL")
st.caption("Prototype SOC augmenté — données simulées, aucune action sur infrastructure réelle.")

result = run_pipeline(DATASET_PATH)
incidents = result.incidents

# --- KPI ---------------------------------------------------------------
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Alertes brutes", result.collection_report.received)
col2.metric("Alertes normalisées", result.normalization_report.normalized)
col3.metric("Incidents corrélés", len(incidents))
col4.metric("Critiques", sum(1 for i in incidents if i.criticality_class == "Critique"))
col5.metric("Majeurs", sum(1 for i in incidents if i.criticality_class == "Majeur"))

st.divider()

# --- Filtres -------------------------------------------------------------
st.sidebar.header("Filtres")
sites = sorted({i.site for i in incidents})
criticites = ["Critique", "Majeur", "Moyen", "Mineur", "Informationnel"]

site_filter = st.sidebar.multiselect("Site", sites, default=sites)
crit_filter = st.sidebar.multiselect("Criticité", criticites, default=criticites)

filtered = [
    i for i in incidents
    if i.site in site_filter and i.criticality_class in crit_filter
]

# --- Tableau principal -----------------------------------------------------
st.subheader(f"Incidents corrélés ({len(filtered)})")

if filtered:
    df = pd.DataFrame([{
        "ID": i.incident_id,
        "Type": i.incident_type,
        "Score": i.score_total,
        "Criticité": i.criticality_class,
        "Règle": i.rule_name,
        "Site": i.site,
        "Actif": i.asset,
        "Sources": ", ".join(i.sources_tools),
        "Nb alertes": len(i.source_alerts),
        "Statut": i.status,
    } for i in filtered])

    st.dataframe(df, use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Détail d'un incident")
    selected_id = st.selectbox("Choisir un incident", [i.incident_id for i in filtered])
    inc = next(i for i in filtered if i.incident_id == selected_id)

    c1, c2 = st.columns([2, 1])
    with c1:
        st.markdown(f"**Type** : {inc.incident_type}")
        st.markdown(f"**Règle déclenchée** : `{inc.rule_name}`")
        st.markdown(f"**Site / Actif** : {inc.site} / {inc.asset}")
        st.markdown(f"**Alertes sources** ({len(inc.source_alerts)}) : {', '.join(inc.source_alerts)}")
        st.markdown(f"**Outils impliqués** : {', '.join(inc.sources_tools)}")
        st.markdown("**Recommandation** :")
        st.info(inc.recommendation)
    with c2:
        st.markdown(f"### Score : {inc.score_total}/100 — {inc.criticality_class}")
        st.bar_chart(pd.Series(inc.score_breakdown))
else:
    st.warning("Aucun incident ne correspond aux filtres sélectionnés.")

# --- Graphiques globaux ---------------------------------------------------
st.divider()
st.subheader("Vue d'ensemble")

g1, g2 = st.columns(2)
with g1:
    st.markdown("**Incidents par criticité**")
    crit_counts = pd.Series([i.criticality_class for i in incidents]).value_counts()
    st.bar_chart(crit_counts)
with g2:
    st.markdown("**Incidents par site**")
    site_counts = pd.Series([i.site for i in incidents]).value_counts()
    st.bar_chart(site_counts)

st.caption(
    f"Alertes non corrélées (restent informationnelles) : {len(result.uncorrelated)}"
)
