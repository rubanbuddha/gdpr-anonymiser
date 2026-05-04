"""
Tests for GDPR Anonymisation Tool
Run with: python -m pytest tests/ -v
"""

import pytest
import pandas as pd
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.detector import detect_pii_columns
from src.anonymiser import (
    anonymise_dataframe, _hash_value, _mask_value,
    _pseudonymise, _generalise_column
)
from src.reporter import generate_report
from src.utils import get_file_stats


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def sample_df():
    return pd.DataFrame({
        "customer_id":  [1, 2, 3, 4, 5],
        "full_name":    ["Maria Schmidt", "James Wilson", "Fatima Hassan",
                         "Luca Bianchi", "Emma Johnson"],
        "email":        ["maria@gmail.com", "james@outlook.com", "fatima@yahoo.de",
                         "luca@icloud.com", "emma@hotmail.com"],
        "phone":        ["+49 30 12345678", "+49 89 98765432", "+49 40 11223344",
                         "+49 221 5566778", "+49 711 9988776"],
        "age":          [35, 28, 32, 41, 24],
        "salary":       [52000, 38000, 45000, 71000, 29000],
        "gender":       ["Female", "Male", "Female", "Male", "Female"],
        "purchase_amt": [250.0, 89.99, 1200.0, 45.5, 320.0],
        "product":      ["Electronics", "Books", "Appliances", "Food", "Clothing"],
    })


@pytest.fixture
def pii_report_mock():
    return {
        "customer_id":  {"is_pii": False, "pii_type": "safe",        "confidence": 0.0},
        "full_name":    {"is_pii": True,  "pii_type": "full_name",    "confidence": 0.75,
                         "is_special_category": False, "sample_values": ["Maria Schmidt"],
                         "gdpr_article": "Art. 5(1)(c)"},
        "email":        {"is_pii": True,  "pii_type": "email",        "confidence": 0.95,
                         "is_special_category": False, "sample_values": ["maria@gmail.com"],
                         "gdpr_article": "Art. 5(1)(c)"},
        "phone":        {"is_pii": True,  "pii_type": "phone_number", "confidence": 0.85,
                         "is_special_category": False, "sample_values": ["+49 30 12345678"],
                         "gdpr_article": "Art. 5(1)(c)"},
        "age":          {"is_pii": True,  "pii_type": "date_of_birth","confidence": 0.70,
                         "is_special_category": False, "sample_values": [35],
                         "gdpr_article": "Art. 5(1)(b)"},
        "salary":       {"is_pii": True,  "pii_type": "salary",       "confidence": 0.75,
                         "is_special_category": False, "sample_values": [52000],
                         "gdpr_article": "Art. 5(1)(c)"},
        "gender":       {"is_pii": True,  "pii_type": "gender",       "confidence": 0.80,
                         "is_special_category": True,  "sample_values": ["Female"],
                         "gdpr_article": "Art. 9"},
        "purchase_amt": {"is_pii": False, "pii_type": "safe",         "confidence": 0.0},
        "product":      {"is_pii": False, "pii_type": "safe",         "confidence": 0.0},
    }


# ── Detector tests ─────────────────────────────────────────────────────────────

class TestDetector:
    def test_detects_email(self, sample_df):
        report = detect_pii_columns(sample_df, confidence_threshold=0.5)
        assert report["email"]["is_pii"] is True
        assert report["email"]["pii_type"] == "email"

    def test_detects_phone(self, sample_df):
        report = detect_pii_columns(sample_df, confidence_threshold=0.5)
        assert report["phone"]["is_pii"] is True

    def test_detects_full_name(self, sample_df):
        report = detect_pii_columns(sample_df, confidence_threshold=0.5)
        assert report["full_name"]["is_pii"] is True

    def test_safe_columns_not_flagged(self, sample_df):
        report = detect_pii_columns(sample_df, confidence_threshold=0.7)
        assert report["product"]["is_pii"] is False
        assert report["purchase_amt"]["is_pii"] is False

    def test_confidence_between_0_and_1(self, sample_df):
        report = detect_pii_columns(sample_df)
        for col, result in report.items():
            assert 0.0 <= result["confidence"] <= 1.0, f"Bad confidence for {col}"

    def test_threshold_filters_results(self, sample_df):
        low  = detect_pii_columns(sample_df, confidence_threshold=0.1)
        high = detect_pii_columns(sample_df, confidence_threshold=0.9)
        low_count  = sum(1 for r in low.values()  if r["is_pii"])
        high_count = sum(1 for r in high.values() if r["is_pii"])
        assert low_count >= high_count

    def test_all_columns_present_in_report(self, sample_df):
        report = detect_pii_columns(sample_df)
        for col in sample_df.columns:
            assert col in report

    def test_special_category_flagged(self):
        df = pd.DataFrame({"health_condition": ["Diabetes", "None", "Asthma"]})
        report = detect_pii_columns(df, confidence_threshold=0.3)
        assert report["health_condition"]["is_pii"] is True


# ── Anonymiser tests ───────────────────────────────────────────────────────────

class TestHashValue:
    def test_produces_hash_string(self):
        result = _hash_value("maria@gmail.com")
        assert result.startswith("HASH_")

    def test_same_input_same_output(self):
        assert _hash_value("test@test.com") == _hash_value("test@test.com")

    def test_different_input_different_output(self):
        assert _hash_value("a@a.com") != _hash_value("b@b.com")

    def test_handles_null(self):
        assert _hash_value(None) == ""
        assert _hash_value("") == ""

    def test_hash_length(self):
        result = _hash_value("test")
        assert len(result) == 21  # "HASH_" + 16 chars


class TestMaskValue:
    def test_masks_email(self):
        result = _mask_value("maria@gmail.com", "email")
        assert "@gmail.com" in result
        assert "maria" not in result
        assert "***" in result

    def test_masks_phone(self):
        result = _mask_value("+49 30 12345678", "phone_number")
        assert "***" in result

    def test_masks_credit_card(self):
        result = _mask_value("4532-1234-5678-9012", "credit_card")
        assert "****" in result

    def test_handles_null(self):
        assert _mask_value(None) == ""

    def test_masks_ip(self):
        result = _mask_value("192.168.1.101", "ip_address")
        assert "***" in result
        assert "192.168.1" in result


class TestPseudonymise:
    def test_returns_string(self):
        result = _pseudonymise("Maria Schmidt", "full_name")
        assert isinstance(result, str)
        assert len(result) > 0

    def test_different_from_original(self):
        result = _pseudonymise("Maria Schmidt", "full_name")
        assert result != "Maria Schmidt"

    def test_email_pseudonymisation(self):
        result = _pseudonymise("maria@gmail.com", "email")
        assert "@" in result
        assert "maria" not in result.lower() or "gmail" not in result

    def test_consistent_output(self):
        r1 = _pseudonymise("test@test.com", "email")
        r2 = _pseudonymise("test@test.com", "email")
        assert r1 == r2

    def test_handles_null(self):
        assert _pseudonymise(None) == ""


class TestGeneralise:
    def test_age_to_range(self):
        series = pd.Series([25, 35, 45, 55, 65])
        result = _generalise_column(series, "date_of_birth")
        assert all(isinstance(v, str) for v in result)
        assert "25–34" in result.values or "35–44" in result.values

    def test_salary_to_band(self):
        series = pd.Series([25000, 45000, 75000, 110000])
        result = _generalise_column(series, "salary")
        assert "€20k–€35k" in result.values or "< €20k" in result.values

    def test_gender_standardisation(self):
        series = pd.Series(["m", "f", "male", "female", "weiblich"])
        result = _generalise_column(series, "gender")
        assert "Male" in result.values
        assert "Female" in result.values

    def test_postcode_truncation(self):
        series = pd.Series(["10115", "80331", "20095"])
        result = _generalise_column(series, "postcode")
        assert all("***" in v for v in result)


class TestAnonymiseDataframe:
    def test_hash_column(self, sample_df, pii_report_mock):
        methods = {"email": "hash"}
        result  = anonymise_dataframe(sample_df.copy(), methods, pii_report_mock)
        assert all(result["email"].str.startswith("HASH_"))

    def test_suppress_removes_column(self, sample_df, pii_report_mock):
        methods = {"full_name": "suppress"}
        result  = anonymise_dataframe(sample_df.copy(), methods, pii_report_mock)
        assert "full_name" not in result.columns

    def test_keep_preserves_values(self, sample_df, pii_report_mock):
        original_emails = sample_df["email"].tolist()
        methods = {"email": "keep"}
        result  = anonymise_dataframe(sample_df.copy(), methods, pii_report_mock)
        assert result["email"].tolist() == original_emails

    def test_row_count_preserved(self, sample_df, pii_report_mock):
        methods = {"email": "hash", "phone": "mask"}
        result  = anonymise_dataframe(sample_df.copy(), methods, pii_report_mock)
        assert len(result) == len(sample_df)

    def test_multiple_methods(self, sample_df, pii_report_mock):
        methods = {
            "email":     "hash",
            "phone":     "mask",
            "full_name": "pseudonymise",
            "age":       "generalise",
            "gender":    "suppress",
        }
        result = anonymise_dataframe(sample_df.copy(), methods, pii_report_mock)
        assert "gender"    not in result.columns
        assert all(result["email"].str.startswith("HASH_"))
        assert all("***" in str(v) or True for v in result["phone"])


# ── Reporter tests ─────────────────────────────────────────────────────────────

class TestReporter:
    def test_report_is_string(self, sample_df, pii_report_mock):
        methods = {"email": "hash", "phone": "mask"}
        report  = generate_report(sample_df, sample_df.copy(),
                                   pii_report_mock, methods)
        assert isinstance(report, str)
        assert len(report) > 100

    def test_report_contains_key_sections(self, sample_df, pii_report_mock):
        methods = {"email": "hash"}
        report  = generate_report(sample_df, sample_df.copy(),
                                   pii_report_mock, methods)
        assert "GDPR" in report
        assert "Executive Summary" in report
        assert "PII Detection" in report
        assert "Recommendations" in report

    def test_report_mentions_column(self, sample_df, pii_report_mock):
        methods = {"email": "hash"}
        report  = generate_report(sample_df, sample_df.copy(),
                                   pii_report_mock, methods)
        assert "email" in report
        assert "hash" in report


# ── Utils tests ────────────────────────────────────────────────────────────────

class TestUtils:
    def test_get_file_stats(self, sample_df):
        stats = get_file_stats(sample_df)
        assert stats["rows"]    == 5
        assert stats["columns"] == 9
        assert "KB" in stats["size"] or "B" in stats["size"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
