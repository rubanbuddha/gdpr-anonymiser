"""
GDPR Data Anonymisation Tool
Author: Ruban Buddha Kanmani Rajan
Description: Automatically detects and anonymises PII in CSV/Excel files
             to ensure GDPR compliance. Supports masking, hashing,
             pseudonymisation, generalisation, and suppression.
"""

import streamlit as st
import pandas as pd
import io
import json
from src.detector import detect_pii_columns
from src.anonymiser import anonymise_dataframe
from src.reporter import generate_report
from src.utils import load_file, get_file_stats

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="GDPR Anonymisation Tool",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ─────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main-header { font-size: 2rem; font-weight: 600; margin-bottom: 0.25rem; }
    .sub-header  { color: #666; font-size: 1rem; margin-bottom: 2rem; }
    .pii-badge   { background: #fff0f0; color: #cc0000; padding: 3px 10px;
                   border-radius: 12px; font-size: 12px; font-weight: 500;
                   border: 1px solid #ffcccc; margin: 2px; display: inline-block; }
    .safe-badge  { background: #f0fff0; color: #006600; padding: 3px 10px;
                   border-radius: 12px; font-size: 12px; font-weight: 500;
                   border: 1px solid #ccffcc; margin: 2px; display: inline-block; }
    .metric-card { background: #f8f9fa; border-radius: 8px; padding: 1rem;
                   border: 1px solid #e0e0e0; text-align: center; }
    .risk-high   { color: #cc0000; font-weight: bold; }
    .risk-medium { color: #ff8800; font-weight: bold; }
    .risk-low    { color: #006600; font-weight: bold; }
</style>
""", unsafe_allow_html=True)

# ── Session state ─────────────────────────────────────────────────────────────
for key in ["df_original", "df_anonymised", "pii_report",
            "file_uploaded", "anonymised"]:
    if key not in st.session_state:
        st.session_state[key] = None

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🔒 GDPR Anonymiser")
    st.markdown("---")

    uploaded_file = st.file_uploader(
        "Upload CSV or Excel file",
        type=["csv", "xlsx", "xls"],
        help="Upload the dataset you want to anonymise.",
    )

    if uploaded_file:
        st.markdown("### ⚙️ Anonymisation Settings")

        default_method = st.selectbox(
            "Default method for PII columns",
            [
                "hash (SHA-256)",
                "mask (replace with ***)",
                "pseudonymise (fake data)",
                "generalise (age ranges etc.)",
                "suppress (remove column)",
            ],
            help="How to handle detected PII columns by default.",
        )

        confidence_threshold = st.slider(
            "Detection confidence threshold",
            min_value=0.1, max_value=1.0, value=0.5, step=0.05,
            help="Lower = detect more PII (more false positives). Higher = only flag obvious PII.",
        )

        detect_btn = st.button("🔍 Scan for PII", type="primary", use_container_width=True)

        st.markdown("---")
        st.markdown("### 📋 GDPR Article Reference")
        with st.expander("Key GDPR principles"):
            st.markdown("""
**Art. 5** — Data minimisation: collect only what's necessary

**Art. 25** — Privacy by design: anonymise before processing

**Art. 32** — Security: protect personal data technically

**Art. 83** — Fines up to €20M or 4% of global turnover

**Recital 26** — Anonymised data falls outside GDPR scope
            """)

# ── Main content ───────────────────────────────────────────────────────────────
st.markdown('<div class="main-header">🔒 GDPR Data Anonymisation Tool</div>',
            unsafe_allow_html=True)
st.markdown('<div class="sub-header">Automatically detect and anonymise PII to ensure GDPR compliance</div>',
            unsafe_allow_html=True)

if not uploaded_file:
    # Landing state
    col1, col2, col3, col4 = st.columns(4)
    col1.markdown('<div class="metric-card"><h3>🔍</h3><b>Auto-detect</b><br><small>Names, emails, phones, IDs</small></div>', unsafe_allow_html=True)
    col2.markdown('<div class="metric-card"><h3>🔐</h3><b>5 methods</b><br><small>Hash, mask, pseudonymise, generalise, suppress</small></div>', unsafe_allow_html=True)
    col3.markdown('<div class="metric-card"><h3>📊</h3><b>Risk report</b><br><small>GDPR compliance score per column</small></div>', unsafe_allow_html=True)
    col4.markdown('<div class="metric-card"><h3>📥</h3><b>Export</b><br><small>Download clean CSV + audit report</small></div>', unsafe_allow_html=True)

    st.info("👈 Upload a CSV or Excel file in the sidebar to get started.")

    with st.expander("ℹ️ What counts as PII under GDPR?"):
        st.markdown("""
Personal Identifiable Information (PII) includes any data that can identify a natural person:

**Direct identifiers:** Full name, email address, phone number, national ID, passport number,
date of birth, home address, IP address, biometric data

**Indirect identifiers:** Age, gender, postcode, job title, employer — when combined with
other data they can identify a person

**Special categories (Art. 9):** Health data, racial/ethnic origin, political opinions,
religious beliefs, sexual orientation — these require extra protection

This tool detects both direct and indirect identifiers and suggests appropriate anonymisation methods.
        """)

else:
    # Load file
    try:
        df = load_file(uploaded_file)
        st.session_state.df_original = df
        stats = get_file_stats(df)

        # File stats row
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Rows", f"{stats['rows']:,}")
        c2.metric("Columns", stats['columns'])
        c3.metric("File size", stats['size'])
        c4.metric("File type", stats['type'].upper())

        st.markdown("---")

        # ── Scan results ─────────────────────────────────────────────────────
        if detect_btn or st.session_state.pii_report:

            if detect_btn:
                with st.spinner("Scanning for PII..."):
                    report = detect_pii_columns(df, confidence_threshold)
                    st.session_state.pii_report = report

            report = st.session_state.pii_report
            pii_cols    = [c for c, r in report.items() if r["is_pii"]]
            safe_cols   = [c for c, r in report.items() if not r["is_pii"]]
            risk_score  = round(len(pii_cols) / len(df.columns) * 100)

            # Risk summary
            st.markdown("### 🎯 PII Detection Results")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("PII Columns Found", len(pii_cols), delta=f"{risk_score}% of data")
            m2.metric("Safe Columns", len(safe_cols))
            m3.metric("Risk Score",
                      f"{'HIGH' if risk_score > 60 else 'MEDIUM' if risk_score > 30 else 'LOW'}",
                      delta=f"{risk_score}%")
            m4.metric("Rows at Risk", f"{len(df):,}")

            # Column breakdown
            col_left, col_right = st.columns([1, 1])

            with col_left:
                st.markdown("#### 🔴 PII Columns Detected")
                if pii_cols:
                    for col in pii_cols:
                        info = report[col]
                        conf = int(info['confidence'] * 100)
                        st.markdown(
                            f'<span class="pii-badge">🔴 {col}</span> '
                            f'<small>→ {info["pii_type"]} ({conf}% confidence)</small>',
                            unsafe_allow_html=True
                        )
                else:
                    st.success("No PII detected!")

            with col_right:
                st.markdown("#### 🟢 Safe Columns")
                for col in safe_cols:
                    st.markdown(f'<span class="safe-badge">🟢 {col}</span>',
                                unsafe_allow_html=True)

            st.markdown("---")

            # ── Per-column settings ───────────────────────────────────────────
            st.markdown("### ⚙️ Anonymisation Method per Column")
            st.markdown("Review each detected PII column and choose how to handle it:")

            method_map = {
                "hash (SHA-256)": "hash",
                "mask (replace with ***)": "mask",
                "pseudonymise (fake data)": "pseudonymise",
                "generalise (age ranges etc.)": "generalise",
                "suppress (remove column)": "suppress",
                "keep (do not anonymise)": "keep",
            }

            column_methods = {}

            if pii_cols:
                for col in pii_cols:
                    info = report[col]
                    with st.expander(
                        f"🔴 **{col}** — {info['pii_type']} "
                        f"({int(info['confidence']*100)}% confidence)",
                        expanded=True
                    ):
                        c1, c2 = st.columns([2, 1])
                        with c1:
                            method_label = st.selectbox(
                                f"Method for `{col}`",
                                list(method_map.keys()),
                                index=list(method_map.keys()).index(default_method)
                                      if default_method in method_map else 0,
                                key=f"method_{col}",
                                help=f"Detected as: {info['pii_type']}\n"
                                     f"Sample values: {info['sample_values']}"
                            )
                            column_methods[col] = method_map[method_label]
                        with c2:
                            st.markdown(f"**Sample values:**")
                            for v in info["sample_values"][:3]:
                                st.code(str(v))

            # ── Anonymise button ───────────────────────────────────────────────
            st.markdown("---")
            if st.button("🔐 Anonymise Dataset", type="primary",
                         use_container_width=False, disabled=not pii_cols):

                with st.spinner("Anonymising data..."):
                    df_anon = anonymise_dataframe(df.copy(), column_methods, report)
                    st.session_state.df_anonymised = df_anon
                    st.session_state.anonymised = True
                st.success("✅ Dataset anonymised successfully!")

            # ── Results ────────────────────────────────────────────────────────
            if st.session_state.anonymised and st.session_state.df_anonymised is not None:
                df_anon = st.session_state.df_anonymised

                st.markdown("### 📊 Before vs After")
                tab1, tab2, tab3 = st.tabs(["Original Data", "Anonymised Data", "Audit Report"])

                with tab1:
                    st.dataframe(df.head(20), use_container_width=True)

                with tab2:
                    st.dataframe(df_anon.head(20), use_container_width=True)
                    # Highlight what changed
                    changed = [c for c in column_methods if column_methods[c] != "keep"
                               and c in df_anon.columns]
                    removed = [c for c in column_methods if column_methods[c] == "suppress"]
                    if changed:
                        st.info(f"**Modified columns:** {', '.join(changed)}")
                    if removed:
                        st.warning(f"**Removed columns:** {', '.join(removed)}")

                with tab3:
                    report_text = generate_report(df, df_anon, report, column_methods)
                    st.markdown(report_text)

                # ── Downloads ──────────────────────────────────────────────────
                st.markdown("### 📥 Download Results")
                dl1, dl2, dl3 = st.columns(3)

                with dl1:
                    csv_data = df_anon.to_csv(index=False).encode("utf-8")
                    st.download_button(
                        "📥 Download Anonymised CSV",
                        data=csv_data,
                        file_name="anonymised_data.csv",
                        mime="text/csv",
                        use_container_width=True,
                    )

                with dl2:
                    excel_buf = io.BytesIO()
                    df_anon.to_excel(excel_buf, index=False)
                    st.download_button(
                        "📥 Download Anonymised Excel",
                        data=excel_buf.getvalue(),
                        file_name="anonymised_data.xlsx",
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        use_container_width=True,
                    )

                with dl3:
                    report_text = generate_report(df, df_anon, report, column_methods)
                    st.download_button(
                        "📄 Download Audit Report",
                        data=report_text,
                        file_name="gdpr_audit_report.md",
                        mime="text/markdown",
                        use_container_width=True,
                    )

        else:
            # Show raw data preview before scanning
            st.markdown("### 👁️ Data Preview")
            st.dataframe(df.head(10), use_container_width=True)
            st.info("👈 Click **Scan for PII** in the sidebar to detect personal data.")

    except Exception as e:
        st.error(f"Error loading file: {e}")
        st.info("Make sure your file is a valid CSV or Excel file.")
