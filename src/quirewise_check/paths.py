"""Filesystem locations for product data shipped with the tool."""
from __future__ import annotations

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
TOOL_ROOT = PACKAGE_DIR.parents[1]
DATA_DIR = PACKAGE_DIR / "data"
DEFAULT_RULESET = DATA_DIR / "ruleset.json"
DEFAULT_BASELINE = DATA_DIR / "baseline.json"
DEFAULT_SCHEMAS = DATA_DIR / "schemas"
RUNTIME_LOCK = DATA_DIR / "runtime-lock.json"
INTEGRATION_LOCK = DATA_DIR / "integration.json"
DEFAULT_SCHEMA_FILES = {
    "corpus": "corpus-manifest.schema.json",
    "ir": "ir-v1.schema.json",
    "provider": "provider-descriptor.schema.json",
    "capability": "capability-matrix.schema.json",
}
