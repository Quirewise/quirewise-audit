"""Reviewed edit-project wire contract and opt-in API checks.

An edit project is an explicitly versioned, self-contained editor snapshot
format (for example PDF-D3B's base PDF + image-edit journal).  The contract
lives in the trusted repository profile; this module reads the public header
and top-level CMake file from the same Git commit as the structural scan and
rejects drift in the format constants, stable error codes, public API names
or opt-in build option.
"""
from __future__ import annotations

import ast
import re

from .audit_engine import git


def _ident(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) is not None


def valid_contract(contract):
    if not isinstance(contract, dict):
        return False
    for key in ("name", "header", "cmake_option", "target"):
        if not isinstance(contract.get(key), str) or not contract[key]:
            return False
    if not isinstance(contract.get("header"), str) or contract["header"].startswith("/") or ".." in contract["header"].split("/"):
        return False
    api = contract.get("api")
    if not isinstance(api, list) or len(api) != 2 or not all(_ident(item) for item in api):
        return False
    fmt = contract.get("format")
    if not isinstance(fmt, dict):
        return False
    if not isinstance(fmt.get("magic"), str) or not re.fullmatch(r"[A-Za-z0-9]{1,16}", fmt["magic"]):
        return False
    for key in ("version", "header_size", "footer_size", "event_header_size",
                "endian_marker", "max_events", "max_size"):
        value = fmt.get(key)
        if type(value) is not int or value <= 0:
            return False
    codes = contract.get("error_codes")
    if not isinstance(codes, dict) or not codes:
        return False
    for macro, value in codes.items():
        if not _ident(macro) or not isinstance(value, str) or not value.startswith("pdf/edit_project_"):
            return False
    return True


def discover(repo, revision, contract):
    """Read the contract header and top-level CMake file at the audited commit."""
    paths = ("CMakeLists.txt", contract["header"])
    files = {}
    for row in git(repo, "ls-tree", "-rz", revision, "--", *paths).split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if mode in (b"100644", b"100755") and kind == b"blob":
            files[path.decode("utf-8")] = git(repo, "cat-file", "blob", oid)
    return files


def _macros(header):
    # Join C backslash-newline continuations before collecting simple defines.
    text = re.sub(rb"\\\r?\n", b" ", header)
    macros = {}
    for line in text.splitlines():
        match = re.match(rb"^[ \t]*#[ \t]*define[ \t]+([A-Za-z0-9_]+)[ \t]+(.+?)[ \t]*$", line)
        if match:
            macros[match.group(1).decode("ascii")] = match.group(2).decode("utf-8", "replace")
    return macros


def _int_value(expression):
    """Evaluate a small C integer constant expression without executing code."""
    if not re.fullmatch(r"[0-9a-fA-FxXuUlL\s()+\-*|&<>]+", expression):
        raise ValueError("unsupported characters")
    cleaned = re.sub(r"(?<=[0-9a-fA-F])[uUlL]+\b", "", expression)
    tree = ast.parse(cleaned, mode="eval")

    def walk(node):
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Invert)):
            value = walk(node.operand)
            return +value if isinstance(node.op, ast.UAdd) else (
                -value if isinstance(node.op, ast.USub) else ~value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (
                ast.Add, ast.Sub, ast.Mult, ast.BitOr, ast.BitAnd, ast.LShift, ast.RShift)):
            left, right = walk(node.left), walk(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.BitOr):
                return left | right
            if isinstance(node.op, ast.BitAnd):
                return left & right
            if isinstance(node.op, ast.LShift):
                return left << right
            return left >> right
        raise ValueError("unsupported integer expression")

    return walk(tree)


def check_contract(files, contract):
    errors = []
    header_path = contract["header"]
    wanted = ("CMakeLists.txt", header_path)
    missing = sorted(set(wanted) - set(files))
    if missing:
        return ["EDIT_PROJECT_MISSING " + path for path in missing]

    header = files[header_path]
    cmake = files["CMakeLists.txt"]
    fmt = contract["format"]
    macros = _macros(header)

    if macros.get("QW_PDF_EDIT_PROJECT_MAGIC") != '"' + fmt["magic"] + '"':
        errors.append("EDIT_PROJECT_FORMAT QW_PDF_EDIT_PROJECT_MAGIC")
    numeric = (
        ("QW_PDF_EDIT_PROJECT_VERSION", "version"),
        ("QW_PDF_EDIT_PROJECT_HEADER_SIZE", "header_size"),
        ("QW_PDF_EDIT_PROJECT_FOOTER_SIZE", "footer_size"),
        ("QW_PDF_EDIT_PROJECT_EVENT_HEADER_SIZE", "event_header_size"),
        ("QW_PDF_EDIT_PROJECT_ENDIAN_MARKER", "endian_marker"),
        ("QW_PDF_EDIT_PROJECT_MAX_EVENTS", "max_events"),
        ("QW_PDF_EDIT_PROJECT_MAX_SIZE", "max_size"),
    )
    for macro, key in numeric:
        value = macros.get(macro)
        try:
            actual = _int_value(value) if value is not None else None
        except (SyntaxError, ValueError):
            actual = None
        if actual != fmt[key]:
            errors.append("EDIT_PROJECT_FORMAT " + macro)

    for macro, expected in sorted(contract["error_codes"].items()):
        if macros.get(macro) != '"' + expected + '"':
            errors.append("EDIT_PROJECT_ERROR_CODE " + macro)

    for api in contract["api"]:
        if re.search(rb"\b" + api.encode("ascii") + rb"\s*\(", header) is None:
            errors.append("EDIT_PROJECT_API " + api)

    option = re.escape(contract["cmake_option"].encode("ascii"))
    if re.search(rb"(?is)\boption\s*\(\s*" + option + rb"\b\s+\"[^\"]*\"\s+OFF\s*\)", cmake) is None:
        errors.append("EDIT_PROJECT_CMAKE_OPTION " + contract["cmake_option"])
    target = re.escape(contract["target"].encode("ascii"))
    if re.search(rb"(?is)\badd_library\s*\(\s*" + target + rb"\s+ALIAS\s+[A-Za-z0-9_]+\s*\)", cmake) is None:
        errors.append("EDIT_PROJECT_CMAKE_TARGET " + contract["target"])
    return errors
