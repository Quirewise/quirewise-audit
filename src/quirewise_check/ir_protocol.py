"""Discover the standalone IR package and its reviewed wire fixtures in Git."""
from __future__ import annotations

import hashlib
import re
import struct

from .audit_engine import git


HEADERS = ("quirewise/ir/binary.h", "quirewise/ir/ir.h", "quirewise/ir/text.h")
FILES = ("CMakeLists.txt", "include/quirewise/ir/ir.h", "include/quirewise/ir/binary.h",
         "tests/vectors/minimal.qwir", "tests/vectors/minimal.qwb")


def valid_contract(contract):
    if not isinstance(contract, dict):
        return False
    patterns = {"package_version": r"[0-9]+\.[0-9]+\.[0-9]+",
                "qwir": r"[0-9]+\.[0-9]+", "qwb": r"[0-9]+\.[0-9]+",
                "qwir_sha256": r"[a-f0-9]{64}", "qwb_sha256": r"[a-f0-9]{64}"}
    return (type(contract.get("abi")) is int and contract["abi"] > 0
            and all(isinstance(contract.get(key), str) and re.fullmatch(pattern, contract[key])
                    for key, pattern in patterns.items()))


def discover(repo, revision):
    """Read regular blobs from the same commit as the structural scan."""
    files = {}
    for row in git(repo, "ls-tree", "-rz", revision, "--", *FILES).split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, kind, oid = meta.split()
            if mode in (b"100644", b"100755") and kind == b"blob":
                files[path.decode("utf8")] = git(repo, "cat-file", "blob", oid)
    return files


def check_contract(files, exports, contract):
    errors = []
    missing = sorted(set(FILES) - files.keys())
    if sorted(exports) != list(HEADERS):
        errors.append("IR_EXPORTS public header set differs from the reviewed surface")
    if missing:
        return errors + ["IR_MISSING " + name for name in missing]

    cmake, core, binary, text, wire = (files[name] for name in FILES)
    package = contract["package_version"].encode("ascii")
    versions = re.findall(rb"(?im)^\s*project\s*\(\s*QuirewiseIr\s+VERSION\s+([0-9.]+)\b", cmake)
    if versions != [package] or not re.search(
            rb"(?im)^\s*add_library\s*\(\s*Quirewise::Ir\s+ALIAS\s+quirewise_ir\s*\)", cmake):
        errors.append("IR_PACKAGE expected the reviewed QuirewiseIr version and target")

    def macro(header, key, value):
        matches = re.findall(rb"(?m)^[ \t]*#[ \t]*define[ \t]+" + key + rb"[ \t]+(\S+)", header)
        if matches != [value]:
            errors.append("IR_VERSION " + key.decode("ascii"))

    macro(core, b"QWIR_VERSION_STRING", b'"' + package + b'"')
    for key, number in zip((b"MAJOR", b"MINOR", b"PATCH"), package.split(b".")):
        macro(core, b"QWIR_VERSION_" + key, number)
    macro(core, b"QWIR_ABI_VERSION", str(contract["abi"]).encode("ascii") + b"u")
    for key, number in zip((b"MAJOR", b"MINOR"), contract["qwb"].split(".")):
        macro(binary, b"QWIR_BINARY_" + key, number.encode("ascii") + b"u")
    if not text.startswith(b"qwir " + contract["qwir"].encode("ascii") + b";\n"):
        errors.append("IR_VERSION QWIR text preamble")
    if (len(wire) < 40 or not wire.startswith(b"QWIRBIN\0")
            or "%d.%d" % struct.unpack_from("<HH", wire, 8) != contract["qwb"]):
        errors.append("IR_VERSION QWB binary header")
    for name, data in (("qwir", text), ("qwb", wire)):
        if hashlib.sha256(data).hexdigest() != contract[name + "_sha256"]:
            errors.append("IR_VECTOR " + name + " content differs from the reviewed fixture")
    return errors
