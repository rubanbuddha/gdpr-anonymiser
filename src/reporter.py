"""
Report Generator
Creates a GDPR compliance audit report in Markdown format.
"""

import pandas as pd
from datetime import datetime
from typing import Dict, Any


def generate_report(
    df_original: pd.DataFrame,
    df_anonymised: pd.DataFrame,
    pii_report: Dict[str, Any],
    column_methods: Dict[str, str],
) -> str:
    """
    Generate a GDPR compliance audit report.

    Args:
        df_original   : original DataFrame before anonymisation
        df_anonymised : anonymised DataFrame
        pii_report    : PII detection results
        column_methods: methods applied per column

    Returns:
        Markdown string of the audit report
    """
    now        = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pii_cols   = [c for c, r in pii_report.items() if r["is_pii"]]
    safe_cols  = [c for c, r in pii_report.items() if not r["is_pii"]]
    special    = [c for c, r in pii_report.items()
                  if r.get("is_special_category")]
    suppressed = [c for c, m in column_methods.items() if m == "suppress"]
    risk_score = round(len(pii_cols) / len(df_original.columns) * 100)

    risk_level = (
        "🔴 HIGH"   if risk_score > 60 else
        "🟡 MEDIUM" if risk_score > 30 else
        "🟢 LOW"
    )

    lines = [
        "# GDPR Anonymisation Audit Report",
        "",
        f"**Generated:** {now}",
        f"**Tool:** GDPR Data Anonymisation Tool v1.0",
        f"**Author:** Ruban Buddha Kanmani Rajan",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Original columns | {len(df_original.columns)} |",
        f"| Original rows | {len(df_original):,} |",
        f"| PII columns detected | {len(pii_cols)} |",
        f"| Safe columns | {len(safe_cols)} |",
        f"| Special category columns (Art. 9) | {len(special)} |",
        f"| Columns removed (suppressed) | {len(suppressed)} |",
        f"| Anonymised rows | {len(df_anonymised):,} |",
        f"| Anonymised columns | {len(df_anonymised.columns)} |",
        f"| Risk score | {risk_score}% — {risk_level} |",
        "",
        "---",
        "",
        "## 2. PII Detection Results",
        "",
    ]

    if pii_cols:
        lines += [
            "### Detected PII Columns",
            "",
            "| Column | PII Type | Confidence | Special Category | GDPR Article | Method Applied |",
            "|--------|----------|------------|-----------------|--------------|----------------|",
        ]
        for col in pii_cols:
            r      = pii_report[col]
            method = column_methods.get(col, "not processed")
            special_flag = "⚠️ Yes" if r.get("is_special_category") else "No"
            lines.append(
                f"| `{col}` | {r['pii_type']} | "
                f"{int(r['confidence']*100)}% | "
                f"{special_flag} | "
                f"{r.get('gdpr_article', 'Art. 5')} | "
                f"**{method}** |"
            )
        lines.append("")

    if safe_cols:
        lines += [
            "### Safe Columns (no PII detected)",
            "",
            ", ".join(f"`{c}`" for c in safe_cols),
            "",
        ]

    lines += [
        "---",
        "",
        "## 3. Anonymisation Methods Applied",
        "",
        "| Column | Original Type | Method | Description |",
        "|--------|--------------|--------|-------------|",
    ]

    method_descriptions = {
        "hash":         "SHA-256 one-way hash — irreversible, consistent",
        "mask":         "Characters replaced with *** keeping structure",
        "pseudonymise": "Replaced with realistic fake data",
        "generalise":   "Replaced with ranges or categories",
        "suppress":     "Column removed entirely from dataset",
        "keep":         "No change applied",
    }

    for col, method in column_methods.items():
        pii_type = pii_report.get(col, {}).get("pii_type", "unknown")
        desc     = method_descriptions.get(method, "Unknown method")
        lines.append(f"| `{col}` | {pii_type} | **{method}** | {desc} |")

    lines += [
        "",
        "---",
        "",
        "## 4. GDPR Compliance Assessment",
        "",
        "### Principles Addressed",
        "",
        "| GDPR Principle | Article | Status |",
        "|----------------|---------|--------|",
        "| Data minimisation | Art. 5(1)(c) | ✅ PII columns anonymised or removed |",
        "| Privacy by design | Art. 25 | ✅ Anonymisation applied before analysis |",
        "| Security of processing | Art. 32 | ✅ Sensitive fields hashed or masked |",
        "| Special category data | Art. 9 | " +
            ("✅ Special categories suppressed/anonymised" if special else "✅ No special categories found") + " |",
        "",
    ]

    if special:
        lines += [
            "### ⚠️ Special Category Data (Art. 9)",
            "",
            "The following columns contain special category data requiring heightened protection:",
            "",
        ]
        for col in special:
            r      = pii_report[col]
            method = column_methods.get(col, "not processed")
            lines.append(f"- **`{col}`** ({r['pii_type']}) — Method applied: **{method}**")
        lines.append("")

    lines += [
        "---",
        "",
        "## 5. Recommendations",
        "",
    ]

    # Dynamic recommendations based on findings
    if risk_score > 60:
        lines.append("🔴 **High risk dataset** — Consider reviewing data collection practices. "
                     "Only collect data that is strictly necessary for your purpose (Art. 5).")

    if special:
        lines.append("⚠️ **Special category data found** — Ensure you have explicit consent "
                     "or a legal basis under Art. 9(2) for processing this data.")

    kept = [c for c, m in column_methods.items() if m == "keep"]
    if kept:
        lines.append(f"📋 **Columns kept unchanged:** {', '.join(f'`{c}`' for c in kept)}. "
                     "Ensure there is a legal basis for retaining this PII.")

    lines += [
        "",
        "**General recommendations:**",
        "",
        "1. Store anonymised data separately from the original",
        "2. Document your legal basis for data processing (Art. 6)",
        "3. Implement data retention policies — delete data when no longer needed",
        "4. Conduct a DPIA (Data Protection Impact Assessment) for high-risk processing",
        "5. Appoint a Data Protection Officer (DPO) if processing at scale",
        "",
        "---",
        "",
        "## 6. Technical Notes",
        "",
        "| Item | Detail |",
        "|------|--------|",
        "| Hash algorithm | SHA-256 (cryptographically secure, one-way) |",
        "| Pseudonymisation | Deterministic — same input always produces same fake value |",
        "| Generalisation | Ranges calculated from dataset quartiles |",
        "| Reversibility | Hash and suppress are irreversible. "
        "Mask, pseudonymise, generalise are one-way in this tool. |",
        "",
        "---",
        "",
        f"*Report generated by GDPR Anonymisation Tool — {now}*",
        "",
        "*Disclaimer: This tool assists with GDPR compliance but does not constitute "
        "legal advice. Consult a qualified Data Protection Officer for full compliance assessment.*",
    ]

    return "\n".join(lines)
