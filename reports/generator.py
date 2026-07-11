"""
Reporting - Étape 6 de la chaîne de traitement.

Génère un rapport Word exploitable : résumé exécutif, synthèse technique,
incidents prioritaires, qualité de détection, actions proposées, limites.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from docx import Document
from docx.shared import Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH

from core.models import Incident
from core.pipeline import PipelineResult

CRIT_COLORS = {
    "Critique": RGBColor(0xC0, 0x00, 0x00),
    "Majeur": RGBColor(0xE3, 0x6C, 0x09),
    "Moyen": RGBColor(0xBF, 0x8F, 0x00),
    "Mineur": RGBColor(0x38, 0x76, 0x1D),
    "Informationnel": RGBColor(0x5A, 0x5A, 0x5A),
}


def _add_title(doc: Document, text: str, size: int = 20):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(text)
    run.bold = True
    run.font.size = Pt(size)


def _incident_table(doc: Document, incidents: list[Incident]):
    table = doc.add_table(rows=1, cols=6)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    for i, h in enumerate(["ID", "Type", "Score", "Criticité", "Site", "Règle"]):
        hdr[i].text = h
        for p in hdr[i].paragraphs:
            for r in p.runs:
                r.bold = True

    for inc in incidents:
        row = table.add_row().cells
        row[0].text = inc.incident_id
        row[1].text = inc.incident_type
        row[2].text = str(inc.score_total)
        row[3].text = inc.criticality_class
        row[4].text = inc.site
        row[5].text = inc.rule_name
    return table


def generate_report(result: PipelineResult, output_path: str | Path) -> Path:
    incidents = result.incidents
    output_path = Path(output_path)

    doc = Document()
    _add_title(doc, "Rapport de corrélation d'alertes réseau et sécurité")
    _add_title(doc, "SOTETEL — Prototype SOC augmenté", size=13)
    doc.add_paragraph(f"Généré le {datetime.now().strftime('%Y-%m-%d %H:%M')}").alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()

    # 1. Résumé exécutif
    doc.add_heading("1. Résumé exécutif", level=1)
    nb_crit = sum(1 for i in incidents if i.criticality_class == "Critique")
    nb_maj = sum(1 for i in incidents if i.criticality_class == "Majeur")
    doc.add_paragraph(
        f"Sur {result.collection_report.received} alertes brutes collectées, "
        f"{result.normalization_report.normalized} ont été normalisées avec succès "
        f"({result.normalization_report.rejected} rejetées). Le moteur a détecté "
        f"{len(incidents)} incident(s) corrélé(s), dont {nb_crit} classé(s) Critique "
        f"et {nb_maj} classé(s) Majeur. {len(result.uncorrelated)} alerte(s) isolée(s) "
        f"restent au niveau informationnel, réduisant le bruit transmis aux équipes techniques."
    )

    # 2. Synthèse technique
    doc.add_heading("2. Synthèse technique", level=1)
    tools = sorted({t for i in incidents for t in i.sources_tools})
    rules = sorted({i.rule_name for i in incidents})
    doc.add_paragraph(f"Sources ayant contribué à la détection : {', '.join(tools) or 'aucune'}.")
    doc.add_paragraph(f"Règles de corrélation déclenchées : {', '.join(rules) or 'aucune'}.")

    # 3. Incidents prioritaires
    doc.add_heading("3. Incidents prioritaires", level=1)
    if incidents:
        _incident_table(doc, incidents)
    else:
        doc.add_paragraph("Aucun incident détecté sur ce jeu de données.")

    doc.add_heading("Détail et recommandations", level=2)
    for inc in incidents:
        p = doc.add_paragraph()
        run = p.add_run(f"{inc.incident_id} — {inc.incident_type} "
                         f"(score {inc.score_total}/100, {inc.criticality_class})")
        run.bold = True
        run.font.color.rgb = CRIT_COLORS.get(inc.criticality_class, RGBColor(0, 0, 0))
        doc.add_paragraph(f"Alertes sources : {', '.join(inc.source_alerts)}")
        doc.add_paragraph(f"Recommandation : {inc.recommendation}")
        doc.add_paragraph()

    # 4. Qualité de détection
    doc.add_heading("4. Qualité de détection", level=1)
    doc.add_paragraph(
        f"Alertes rejetées à la collecte : {result.collection_report.rejected}. "
        f"Alertes rejetées à la normalisation : {result.normalization_report.rejected} "
        f"(dont doublons : {result.normalization_report.duplicates}). "
        f"Alertes isolées non corrélées : {len(result.uncorrelated)}."
    )

    # 5. Actions proposées
    doc.add_heading("5. Actions proposées", level=1)
    doc.add_paragraph(
        "Prioriser le traitement des incidents Critique et Majeur, valider les "
        "recommandations associées, surveiller les incidents Moyen, et ajuster "
        "les seuils de corrélation si des faux positifs récurrents apparaissent."
    )

    # 6. Limites
    doc.add_heading("6. Limites", level=1)
    doc.add_paragraph(
        "Ce rapport est produit à partir de données simulées ou contrôlées, sans "
        "accès à une infrastructure de production. Le prototype ne réalise aucune "
        "action automatique de blocage ou de remédiation."
    )

    # 7. Perspectives
    doc.add_heading("7. Perspectives", level=1)
    doc.add_paragraph(
        "Intégration future avec Wazuh, Zabbix et Snort en temps réel, "
        "automatisation via n8n ou API de ticketing, et exploration d'une "
        "couche d'IA explicable (scoring assisté, RAG documentaire)."
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(output_path)
    return output_path


if __name__ == "__main__":
    from core.pipeline import run_pipeline

    dataset = Path(__file__).resolve().parents[1] / "dataset" / "raw" / "alerts_multisource.csv"
    result = run_pipeline(dataset)
    out = Path(__file__).resolve().parent / "rapport_incidents.docx"
    generate_report(result, out)
    print(f"Rapport généré : {out}")
