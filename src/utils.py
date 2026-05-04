"""
Utilities
File loading, stats, and helper functions.
"""

import io
import pandas as pd
from typing import Dict, Any


SUPPORTED_ENCODINGS = ["utf-8", "latin-1", "iso-8859-1", "cp1252"]


def load_file(uploaded_file) -> pd.DataFrame:
    """Load CSV or Excel file from a Streamlit UploadedFile object."""
    filename = uploaded_file.name.lower()

    if filename.endswith(".csv"):
        raw = uploaded_file.read()
        for enc in SUPPORTED_ENCODINGS:
            try:
                return pd.read_csv(io.BytesIO(raw), encoding=enc)
            except (UnicodeDecodeError, Exception):
                continue
        raise ValueError("Could not decode CSV. Try saving as UTF-8.")

    elif filename.endswith((".xlsx", ".xls")):
        return pd.read_excel(uploaded_file)

    else:
        raise ValueError(f"Unsupported file type: {filename}")


def get_file_stats(df: pd.DataFrame) -> Dict[str, Any]:
    """Return basic stats about a DataFrame for display."""
    csv_size = len(df.to_csv(index=False).encode("utf-8"))
    if csv_size < 1024:
        size_str = f"{csv_size} B"
    elif csv_size < 1024 * 1024:
        size_str = f"{csv_size/1024:.1f} KB"
    else:
        size_str = f"{csv_size/1024/1024:.1f} MB"

    return {
        "rows":    len(df),
        "columns": len(df.columns),
        "size":    size_str,
        "type":    "csv",
        "nulls":   int(df.isnull().sum().sum()),
    }
