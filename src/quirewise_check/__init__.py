"""Quirewise check: structural, corpus and release gate tooling.

The tool version is intentionally independent from the product dependency
locks shipped under ``data/runtime-lock.json`` and ``data/integration.json``.
The reviewed ruleset has its own content-addressed SHA recorded in every
report.
"""
from __future__ import annotations

TOOL_NAME = "quirewise-check"
__version__ = "1.0.1"
