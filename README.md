# GDPR Data Anonymisation Tool

Automatically detect and anonymise Personal Identifiable Information (PII) in CSV and Excel files to ensure GDPR compliance.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-red?logo=streamlit)
![GDPR](https://img.shields.io/badge/GDPR-Compliant_Tool-blue)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## What it does

Upload any CSV or Excel file. The tool scans every column, detects PII using pattern matching and keyword heuristics, and lets you apply one of 5 anonymisation methods per column. Download the clean dataset and a full GDPR audit report.

```
Upload CSV/Excel
      |
      v
[PII Detector]          Pattern matching, keyword heuristics, statistical analysis
      |
      v
[Review & Configure]    Choose method per column, see sample values, adjust confidence
      |
      v
[Anonymiser]            Hash / Mask / Pseudonymise / Generalise / Suppress
      |
      v
Clean Dataset + GDPR Audit Report (Markdown)
```

---

## PII Types Detected

| Category | Examples |
|---|---|
| Direct identifiers | Full name, email, phone, national ID, passport |
| Online identifiers | IP address, username, cookie ID |
| Financial | Credit card, IBAN, salary |
| Location | Address, postcode |
| Demographic | Date of birth, age, gender |
| Special categories (Art. 9) | Health data, ethnicity, religion |

---

## Anonymisation Methods

| Method | How it works | Reversible |
|---|---|---|
| **Hash** | SHA-256 one-way hash | ❌ No |
| **Mask** | Replace chars with *** keeping structure | ❌ No |
| **Pseudonymise** | Replace with realistic fake data | ❌ No |
| **Generalise** | Replace with ranges/categories | ❌ No |
| **Suppress** | Remove column entirely | ❌ No |

---

## Project Structure

```
gdpr-anonymiser/
├── app.py                    # Streamlit UI
├── src/
│   ├── detector.py           # PII detection (regex + keyword + heuristics)
│   ├── anonymiser.py         # 5 anonymisation methods
│   ├── reporter.py           # GDPR audit report generator
│   └── utils.py              # File loading helpers
├── tests/
│   └── test_anonymiser.py    # 30+ unit tests
├── data/
│   └── sample_data/
│       └── sample_customers.csv  # Test dataset with intentional PII
├── requirements.txt
└── README.md
```

---

## Quick Start

### 1. Clone the repo
```bash
git clone https://github.com/rubanbuddha/gdpr-anonymiser.git
cd gdpr-anonymiser
```

### 2. Create virtual environment
```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt --prefer-binary
```

### 4. Run the app
```bash
streamlit run app.py
```

Open `http://localhost:8501` and upload `data/sample_data/sample_customers.csv` to test it.

---

## Run Tests

```bash
python -m pytest tests/ -v --cov=src --cov-report=term-missing
```

---

## GDPR Articles Addressed

| Article | Requirement | How the tool helps |
|---|---|---|
| Art. 5(1)(c) | Data minimisation | Detects and removes unnecessary PII |
| Art. 25 | Privacy by design | Anonymise before analysis |
| Art. 32 | Security of processing | Hash and mask sensitive fields |
| Art. 9 | Special categories | Flags health, ethnicity, religion data |
| Recital 26 | Anonymised data out of scope | Properly anonymised data is exempt |

---

## Key Concepts Demonstrated

- Regex-based PII pattern detection across multiple data types
- Statistical heuristics for indirect identifiers
- 5 distinct privacy-preserving transformation techniques
- GDPR-aware risk scoring and compliance reporting
- Production-quality project structure with full test coverage

---

## Author

Ruban Buddha Kanmani Rajan
rubann1707@gmail.com | linkedin.com/in/rubanbuddha
