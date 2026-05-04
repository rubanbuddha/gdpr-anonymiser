"""
Anonymiser
Implements 5 GDPR-compliant anonymisation methods:
  1. hash         — SHA-256 one-way hash (irreversible)
  2. mask         — Replace characters with ***
  3. pseudonymise — Replace with realistic fake data
  4. generalise   — Replace precise values with ranges/categories
  5. suppress     — Remove the column entirely
"""

import hashlib
import random
import string
import re
import pandas as pd
from typing import Dict, Any


# ── Fake data pools for pseudonymisation ──────────────────────────────────────
FAKE_FIRST_NAMES = [
    "Alex", "Sam", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Quinn",
    "Avery", "Peyton", "Reese", "Hayden", "Dakota", "Skyler", "Cameron",
    "Drew", "Emerson", "Finley", "Harley", "Jamie", "Kendall", "Logan",
    "Parker", "Rowan", "Sage", "Spencer", "Sydney", "Tatum", "Wren", "Blake",
]

FAKE_LAST_NAMES = [
    "Smith", "Johnson", "Brown", "Taylor", "Anderson", "Thomas", "Jackson",
    "White", "Harris", "Martin", "Thompson", "Garcia", "Martinez", "Robinson",
    "Clark", "Rodriguez", "Lewis", "Lee", "Walker", "Hall", "Allen", "Young",
    "Hernandez", "King", "Wright", "Lopez", "Hill", "Scott", "Green", "Adams",
]

FAKE_DOMAINS = [
    "example.com", "test.org", "sample.net", "dummy.io",
    "placeholder.de", "anon.eu", "redacted.com",
]

FAKE_STREETS = [
    "Hauptstraße", "Berliner Str.", "Gartenweg", "Schulstraße",
    "Bahnhofstr.", "Ringstraße", "Parkweg", "Lindenallee",
    "Mozartstraße", "Goethestr.", "Schillerweg", "Fichtestraße",
]

FAKE_CITIES = [
    "Berlin", "Hamburg", "Munich", "Frankfurt", "Stuttgart",
    "Cologne", "Düsseldorf", "Dresden", "Leipzig", "Bremen",
]


def anonymise_dataframe(
    df: pd.DataFrame,
    column_methods: Dict[str, str],
    pii_report: Dict[str, Any],
) -> pd.DataFrame:
    """
    Apply anonymisation methods to specified columns.

    Args:
        df             : DataFrame to anonymise (will be modified in place)
        column_methods : dict mapping column_name → method name
        pii_report     : PII detection report for context

    Returns:
        Anonymised DataFrame
    """
    cols_to_suppress = []

    for col, method in column_methods.items():
        if col not in df.columns:
            continue

        pii_type = pii_report.get(col, {}).get("pii_type", "unknown")

        if method == "suppress":
            cols_to_suppress.append(col)

        elif method == "hash":
            df[col] = df[col].apply(_hash_value)

        elif method == "mask":
            df[col] = df[col].apply(lambda v: _mask_value(v, pii_type))

        elif method == "pseudonymise":
            df[col] = df[col].apply(lambda v: _pseudonymise(v, pii_type))

        elif method == "generalise":
            df[col] = _generalise_column(df[col], pii_type)

        elif method == "keep":
            pass  # do nothing

    # Remove suppressed columns
    df = df.drop(columns=cols_to_suppress, errors="ignore")

    return df


# ── Method 1: Hash ─────────────────────────────────────────────────────────────
def _hash_value(value) -> str:
    """SHA-256 hash — irreversible, same input always gives same output."""
    if pd.isna(value) or str(value).strip() == "":
        return ""
    hashed = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    return f"HASH_{hashed[:16].upper()}"


# ── Method 2: Mask ─────────────────────────────────────────────────────────────
def _mask_value(value, pii_type: str = "unknown") -> str:
    """Replace sensitive parts with asterisks, keeping structure."""
    if pd.isna(value) or str(value).strip() == "":
        return ""

    v = str(value)

    # Email: keep domain, mask local part
    if pii_type == "email" or "@" in v:
        parts = v.split("@")
        if len(parts) == 2:
            masked_local = parts[0][0] + "***" if parts[0] else "***"
            return f"{masked_local}@{parts[1]}"

    # Phone: keep last 2 digits
    if pii_type == "phone_number":
        digits_only = re.sub(r"\D", "", v)
        if len(digits_only) > 4:
            return "***-***-" + digits_only[-2:]

    # Credit card: keep last 4
    if pii_type == "credit_card":
        digits = re.sub(r"\D", "", v)
        if len(digits) >= 4:
            return "****-****-****-" + digits[-4:]

    # IP address: mask last octet
    if pii_type == "ip_address":
        parts = v.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3]) + ".***"

    # IBAN: keep country code and last 4
    if pii_type == "iban" and len(v) > 6:
        return v[:2] + "**" + "*" * (len(v) - 6) + v[-4:]

    # Default: keep first char, mask rest
    if len(v) <= 2:
        return "***"
    return v[0] + "*" * (len(v) - 2) + v[-1]


# ── Method 3: Pseudonymise ─────────────────────────────────────────────────────
def _pseudonymise(value, pii_type: str = "unknown") -> str:
    """Replace with realistic but fake data of the same type."""
    if pd.isna(value) or str(value).strip() == "":
        return ""

    v = str(value)

    # Use value as seed for consistent pseudonymisation
    seed = abs(hash(v)) % (2**31)
    rng  = random.Random(seed)

    if pii_type in ("full_name", "potential_identifier"):
        first = rng.choice(FAKE_FIRST_NAMES)
        last  = rng.choice(FAKE_LAST_NAMES)
        return f"{first} {last}"

    if pii_type == "email":
        first  = rng.choice(FAKE_FIRST_NAMES).lower()
        number = rng.randint(1, 999)
        domain = rng.choice(FAKE_DOMAINS)
        return f"{first}{number}@{domain}"

    if pii_type == "phone_number":
        return f"+49 {rng.randint(100,999)} {rng.randint(1000000,9999999)}"

    if pii_type == "address":
        street = rng.choice(FAKE_STREETS)
        number = rng.randint(1, 200)
        city   = rng.choice(FAKE_CITIES)
        return f"{street} {number}, {city}"

    if pii_type == "username":
        adj  = rng.choice(["happy", "blue", "quick", "bright", "calm"])
        noun = rng.choice(["user", "wolf", "tiger", "panda", "eagle"])
        num  = rng.randint(10, 999)
        return f"{adj}_{noun}_{num}"

    if pii_type == "ip_address":
        return f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"

    # Generic pseudonymisation
    prefix = "".join(rng.choices(string.ascii_uppercase, k=3))
    suffix = "".join(rng.choices(string.digits, k=6))
    return f"PSEUDO_{prefix}{suffix}"


# ── Method 4: Generalise ──────────────────────────────────────────────────────
def _generalise_column(series: pd.Series, pii_type: str = "unknown") -> pd.Series:
    """Replace precise values with ranges or categories."""

    # Age / date of birth → age range
    if pii_type in ("date_of_birth", "age"):
        def age_range(v):
            if pd.isna(v):
                return "Unknown"
            try:
                age = int(re.search(r"\d{2,3}", str(v)).group())
                if age < 18:  return "Under 18"
                elif age < 25: return "18–24"
                elif age < 35: return "25–34"
                elif age < 45: return "35–44"
                elif age < 55: return "45–54"
                elif age < 65: return "55–64"
                else:          return "65+"
            except Exception:
                return "Unknown"
        return series.apply(age_range)

    # Salary / income → bands
    if pii_type == "salary":
        def salary_band(v):
            if pd.isna(v):
                return "Unknown"
            try:
                amount = float(re.sub(r"[^\d.]", "", str(v)))
                if amount < 20000:   return "< €20k"
                elif amount < 35000: return "€20k–€35k"
                elif amount < 50000: return "€35k–€50k"
                elif amount < 75000: return "€50k–€75k"
                elif amount < 100000:return "€75k–€100k"
                else:                return "> €100k"
            except Exception:
                return "Unknown"
        return series.apply(salary_band)

    # Postcode → first 2–3 digits (district level)
    if pii_type in ("postcode", "postcode_de"):
        return series.apply(
            lambda v: str(v)[:2] + "***" if pd.notna(v) and len(str(v)) >= 2 else "Unknown"
        )

    # Gender → binary/non-binary categories
    if pii_type == "gender":
        gender_map = {
            "m": "Male", "male": "Male", "männlich": "Male", "man": "Male",
            "f": "Female", "female": "Female", "weiblich": "Female", "woman": "Female",
            "d": "Diverse", "diverse": "Diverse", "divers": "Diverse",
            "other": "Other", "non-binary": "Other",
        }
        return series.apply(
            lambda v: gender_map.get(str(v).lower().strip(), "Not specified")
            if pd.notna(v) else "Not specified"
        )

    # Generic numeric → percentile bands
    try:
        numeric = pd.to_numeric(series, errors="coerce")
        if numeric.notna().sum() > len(series) * 0.5:
            q1 = numeric.quantile(0.25)
            q2 = numeric.quantile(0.50)
            q3 = numeric.quantile(0.75)

            def band(v):
                if pd.isna(v):
                    return "Unknown"
                n = float(v)
                if n <= q1:   return f"Low (≤{q1:.0f})"
                elif n <= q2: return f"Medium ({q1:.0f}–{q2:.0f})"
                elif n <= q3: return f"High ({q2:.0f}–{q3:.0f})"
                else:         return f"Very High (>{q3:.0f})"
            return numeric.apply(band)
    except Exception:
        pass

    # Generic text → first word only
    return series.apply(
        lambda v: str(v).split()[0] + "..." if pd.notna(v) and str(v).strip() else "Unknown"
    )
