"""Internal-material leak scanning for public trees and published artefacts.

The scanner reports only the matched pattern identifier, relative path and
line number; it never copies matched text into a report, so a leak report can
itself be handled under the same publication rules as the scanned material.
"""
from __future__ import annotations

import io
import os
import re
import tarfile
import zipfile
from pathlib import Path

from .report import sha256_bytes

IGNORED_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules"}
READ_LIMIT = 1 << 20


class LeakScanError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def compile_patterns(ruleset):
    patterns = []
    for entry in ruleset.data.get("internal_material", {}).get("patterns", []):
        try:
            compiled = re.compile(entry["regex"])
        except re.error as exc:
            raise LeakScanError("RULESET_INVALID", "invalid internal-material pattern %s: %s" % (entry.get("id"), exc))
        patterns.append({
            "id": entry.get("id", "pattern"),
            "description": entry.get("description", ""),
            "regex": compiled,
        })
    return patterns


def scan_text(text, patterns, path, findings):
    hits = 0
    for number, line in enumerate(text.splitlines(), 1):
        for pattern in patterns:
            if pattern["regex"].search(line):
                findings.append({
                    "path": path,
                    "line": number,
                    "pattern": pattern["id"],
                    "description": pattern["description"],
                })
                hits += 1
                break
    return hits


def _looks_binary(data):
    return b"\x00" in data[:4096]


def _scan_bytes(data, patterns, display_path, findings, scanned):
    if len(data) > READ_LIMIT:
        scanned["skipped_large"].append(display_path)
        return
    if _looks_binary(data):
        scanned["skipped_binary"].append(display_path)
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    scanned["files"].append(display_path)
    scan_text(text, patterns, display_path, findings)


def _scan_archive(path, patterns, display_path, findings, scanned):
    suffix = "".join(path.suffixes[-2:]).lower()
    try:
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir() or info.file_size > READ_LIMIT:
                        continue
                    member = display_path + "!" + info.filename
                    data = archive.read(info)
                    _scan_bytes(data, patterns, member, findings, scanned)
            return True
        if suffix in {".tar.gz", ".tgz", ".tar"}:
            with tarfile.open(path) as archive:
                for info in archive.getmembers():
                    if not info.isfile() or info.size > READ_LIMIT:
                        continue
                    member = display_path + "!" + info.name
                    handle = archive.extractfile(info)
                    if handle is not None:
                        _scan_bytes(handle.read(), patterns, member, findings, scanned)
            return True
    except (zipfile.BadZipFile, tarfile.TarError, OSError):
        scanned["skipped_unreadable"].append(display_path)
        return True
    return False


def scan_path(root, ruleset, apply_excludes=True):
    """Scan a directory or one file for internal-material patterns."""
    root_path = Path(root)
    if not root_path.exists():
        raise LeakScanError("LEAK_PATH_MISSING", "scan path does not exist")
    patterns = compile_patterns(ruleset)
    excludes = set()
    if apply_excludes:
        excludes = set(ruleset.data.get("internal_material", {}).get("exclude_paths", []))
    findings = []
    scanned = {
        "root_kind": "directory" if root_path.is_dir() else "file",
        "files": [],
        "skipped_binary": [],
        "skipped_large": [],
        "skipped_unreadable": [],
        "excluded": sorted(excludes),
    }
    if root_path.is_file():
        display = root_path.name
        data = root_path.read_bytes()
        if not _scan_archive(root_path, patterns, display, findings, scanned):
            _scan_bytes(data, patterns, display, findings, scanned)
    else:
        for directory, dirnames, filenames in os.walk(root_path):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for filename in sorted(filenames):
                full = Path(directory) / filename
                try:
                    relative = full.relative_to(root_path).as_posix()
                except ValueError:
                    relative = full.name
                if filename == ".git" or relative in excludes:
                    continue
                try:
                    if full.is_symlink():
                        scanned["skipped_unreadable"].append(relative)
                        continue
                    size = full.stat().st_size
                    if size > READ_LIMIT and full.suffix.lower() not in {".zip", ".tar", ".tgz"}:
                        scanned["skipped_large"].append(relative)
                        continue
                    if full.suffix.lower() in {".zip"} or "".join(full.suffixes[-2:]).lower() in {".tar.gz", ".tgz"} or full.suffix.lower() == ".tar":
                        if _scan_archive(full, patterns, relative, findings, scanned):
                            continue
                    data = full.read_bytes()
                    _scan_bytes(data, patterns, relative, findings, scanned)
                except OSError:
                    scanned["skipped_unreadable"].append(relative)
    return {
        "schema_version": "1.0",
        "patterns": [p["id"] for p in patterns],
        "scanned": scanned,
        "findings": findings,
        "verdict": "violated" if findings else "passed",
    }


def _git(repo, *args, data=None):
    import subprocess
    return subprocess.run(
        ["git", "-C", str(repo), *args], input=data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout


def scan_repo_tree(repo, revision, ruleset):
    """Scan tracked text blobs at a revision without writing to the repository."""
    patterns = compile_patterns(ruleset)
    config = ruleset.data.get("internal_material", {})
    excludes = set(config.get("exclude_paths", []))
    limit = int(config.get("max_text_bytes", READ_LIMIT))
    try:
        listing = _git(repo, "ls-tree", "-rz", revision)
    except Exception as exc:
        raise LeakScanError("REVISION_UNREADABLE", "cannot list tracked files: %s" % exc)
    rows = []
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, raw = record.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind != b"blob":
            continue
        path = raw.decode("utf-8")
        if path in excludes:
            continue
        rows.append((path, oid))
    scanned = {
        "root_kind": "git-tree",
        "files": [],
        "skipped_binary": [],
        "skipped_large": [],
        "skipped_unreadable": [],
        "excluded": sorted(excludes),
    }
    findings = []
    if not rows:
        raise LeakScanError("EMPTY_SCAN", "no tracked files at revision")
    data = _git(repo, "cat-file", "--batch", data=b"".join(oid + b"\n" for _, oid in rows))
    offset = 0
    for path, oid in rows:
        end = data.index(b"\n", offset)
        actual, kind, size = data[offset:end].split()
        if actual != oid or kind != b"blob":
            raise LeakScanError("OBJECT_MISSING", "missing tracked object for " + path)
        start = end + 1
        blob = data[start:start + int(size)]
        offset = start + int(size) + 1
        if len(blob) > limit:
            scanned["skipped_large"].append(path)
            continue
        _scan_bytes(blob, patterns, path, findings, scanned)
    return {
        "schema_version": "1.0",
        "patterns": [p["id"] for p in patterns],
        "scanned": scanned,
        "findings": findings,
        "verdict": "violated" if findings else "passed",
    }
