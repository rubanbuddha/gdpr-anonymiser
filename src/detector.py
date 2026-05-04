"""
PII Detector
Scans DataFrame columns and detects Personal Identifiable Information
using pattern matching, keyword heuristics, and statistical analysis.
"""

import re
import pandas as pd
from typing import Dict, Any


# ── Regex patterns for direct PII ─────────────────────────────────────────────
PATTERNS = {
    "email": {
        "regex": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "confidence": 0.95,
    },
    "phone_number": {
    "regex": r"(\+\d{1,3}[\s\-])?\(?\d{3,5}\)?[\s\-]\d{3,5}[\s\-]\d{4,8}",
    "confidence": 0.85,
    },
    "ip_address": {
        "regex": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "confidence": 0.90,
    },
    "credit_card": {
    "regex": r"\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b",
    "confidence": 0.85,
    },
    "national_id_de": {
        "regex": r"\b[A-Z]{1,2}\d{6,9}\b",
        "confidence": 0.80,
    },
    "iban": {
        "regex": r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b",
        "confidence": 0.95,
    },
    "date_of_birth": {
    "regex": r"\b\d{1,2}[./\-]\d{1,2}[./\-]\d{4}\b",
    "confidence": 0.70,
    },
    "postcode_de": {
        "regex": r"\b\d{5}\b",
        "confidence": 0.65,
    },
    "url": {
        "regex": r"https?://[^\s]+",
        "confidence": 0.80,
    },
}

# ── Column name keywords that suggest PII ──────────────────────────────────────
PII_KEYWORDS = {
    "full_name":    ["name", "fullname", "full_name", "vorname", "nachname",
                     "firstname", "lastname", "surname", "given_name"],
    "email":        ["email", "e-mail", "mail", "email_address"],
    "phone_number": ["phone", "tel", "mobile", "cell", "fax", "telefon",
                     "handynummer", "rufnummer"],
    "address":      ["address", "addr", "street", "strasse", "hausnummer",
                     "adresse", "location", "wohnort"],
    "date_of_birth":["dob", "birth", "birthdate", "birthday", "born",
                     "geburt", "geburtstag", "geburtsdatum", "age"],
    "national_id":  ["id", "ssn", "passport", "national_id", "personalausweis",
                     "ausweis", "reisepass", "steuer_id", "tax_id"],
    "ip_address":   ["ip", "ip_address", "ipaddress", "client_ip", "user_ip"],
    "gender":       ["gender", "sex", "geschlecht"],
    "ethnicity":    ["race", "ethnicity", "nationality", "herkunft"],
    "health":       ["health", "diagnosis", "illness", "disease", "medication",
                     "gesundheit", "diagnose", "krankheit"],
    "salary":       ["salary", "income", "wage", "gehalt", "lohn", "einkommen"],
    "religion":     ["religion", "faith", "church", "belief"],
    "postcode":     ["postcode", "zip", "plz", "postal_code", "zipcode"],
    "credit_card":  ["card", "credit", "debit", "cc_number", "card_number"],
    "username":     ["username", "user", "login", "userid", "user_id"],
    "cookie":       ["cookie", "session", "token", "device_id"],
}

# ── Special category PII (Art. 9 — needs extra protection) ─────────────────────
SPECIAL_CATEGORIES = {
    "health", "ethnicity", "religion", "gender",
}


def detect_pii_columns(
    df: pd.DataFrame,
    confidence_threshold: float = 0.5,
) -> Dict[str, Any]:
    """
    Scan all columns in a DataFrame for PII.

    Args:
        df                   : input DataFrame
        confidence_threshold : minimum confidence score to flag as PII (0–1)

    Returns:
        dict mapping column_name → detection result dict
    """
    results = {}

    for col in df.columns:
        col_lower = col.lower().replace(" ", "_").replace("-", "_")
        series    = df[col].dropna().astype(str)

        result = {
            "is_pii":        False,
            "pii_type":      "safe",
            "confidence":    0.0,
            "detection_method": "none",
            "is_special_category": False,
            "gdpr_article":  None,
            "recommended_method": "keep",
            "sample_values": series.head(5).tolist(),
            "unique_count":  df[col].nunique(),
            "null_count":    df[col].isnull().sum(),
        }

        best_confidence = 0.0
        best_type       = "safe"
        best_method     = "none"

        # 1. Column name keyword matching
        for pii_type, keywords in PII_KEYWORDS.items():
            for kw in keywords:
                if kw in col_lower or col_lower in kw:
                    keyword_conf = 0.75
                    if keyword_conf > best_confidence:
                        best_confidence = keyword_conf
                        best_type       = pii_type
                        best_method     = "keyword"

        # 2. Regex pattern matching on values
        if len(series) > 0:
            sample = series.head(100)
            for pii_type, pattern_info in PATTERNS.items():
                try:
                    match_count = sample.str.contains(
                        pattern_info["regex"], regex=True, na=False
                    ).sum()
                    match_ratio = match_count / len(sample)

                    if match_ratio > 0.5:
                        regex_conf = pattern_info["confidence"] * match_ratio
                        if regex_conf > best_confidence:
                            best_confidence = regex_conf
                            best_type       = pii_type
                            best_method     = "regex"
                except Exception:
                    continue

        # 3. Statistical heuristics
        if len(series) > 0:
            unique_ratio = df[col].nunique() / len(df)

            # High cardinality text = likely names or IDs
            if (df[col].dtype == object and
                    unique_ratio > 0.7 and
                    series.str.len().mean() < 50 and
                    best_confidence < 0.5):
                heuristic_conf = 0.55
                if heuristic_conf > best_confidence:
                    best_confidence = heuristic_conf
                    best_type       = "potential_identifier"
                    best_method     = "heuristic"

            # Low cardinality text with gender-like values
            if df[col].dtype == object and unique_ratio < 0.05:
                gender_vals = {"m", "f", "male", "female", "männlich",
                               "weiblich", "divers", "other"}
                col_vals = set(series.str.lower().unique())
                if col_vals.issubset(gender_vals) and len(col_vals) >= 2:
                    if 0.80 > best_confidence:
                        best_confidence = 0.80
                        best_type       = "gender"
                        best_method     = "value_analysis"

        # Apply threshold
        if best_confidence >= confidence_threshold:
            result["is_pii"]             = True
            result["pii_type"]           = best_type
            result["confidence"]         = round(best_confidence, 2)
            result["detection_method"]   = best_method
            result["is_special_category"] = best_type in SPECIAL_CATEGORIES
            result["gdpr_article"]       = _get_gdpr_article(best_type)
            result["recommended_method"] = _recommend_method(best_type)

        results[col] = result

    return results


def _get_gdpr_article(pii_type: str) -> str:
    """Return the most relevant GDPR article for a PII type."""
    mapping = {
        "health":             "Art. 9 — Special categories",
        "ethnicity":          "Art. 9 — Special categories",
        "religion":           "Art. 9 — Special categories",
        "gender":             "Art. 9 — Special categories",
        "email":              "Art. 5(1)(c) — Data minimisation",
        "phone_number":       "Art. 5(1)(c) — Data minimisation",
        "full_name":          "Art. 5(1)(c) — Data minimisation",
        "address":            "Art. 5(1)(c) — Data minimisation",
        "date_of_birth":      "Art. 5(1)(b) — Purpose limitation",
        "national_id":        "Art. 87 — National identification numbers",
        "ip_address":         "Recital 30 — Online identifiers",
        "credit_card":        "Art. 32 — Security of processing",
        "salary":             "Art. 5(1)(c) — Data minimisation",
    }
    return mapping.get(pii_type, "Art. 5 — General principles")


def _recommend_method(pii_type: str) -> str:
    """Recommend the best anonymisation method for a PII type."""
    mapping = {
        "email":              "hash",
        "phone_number":       "mask",
        "full_name":          "pseudonymise",
        "address":            "generalise",
        "date_of_birth":      "generalise",
        "national_id":        "hash",
        "ip_address":         "mask",
        "credit_card":        "mask",
        "health":             "suppress",
        "ethnicity":          "suppress",
        "religion":           "suppress",
        "gender":             "generalise",
        "salary":             "generalise",
        "postcode":           "generalise",
        "username":           "pseudonymise",
        "potential_identifier": "hash",
    }
    return mapping.get(pii_type, "mask")
