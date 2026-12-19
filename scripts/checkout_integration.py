#!/usr/bin/env python3
"""Recreate the explicitly reviewed public integration revision set.

Reads the product dependency pins from ``src/quirewise_check/data/integration.json``
(separate from the tool version and ruleset) and checks out every registered
public package at its full 40-hex commit under ``integration/``.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quirewise_check.paths import INTEGRATION_LOCK  # noqa: E402
from quirewise_check.ruleset import load_ruleset  # noqa: E402


def checkout(item):
    name, sha = item
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("unexpected integration pin for " + name)
    root = Path("integration") / ("quirewise-" + name)
    root.mkdir(parents=True, exist_ok=False)

    def git(*args):
        subprocess.run(["git", *args], cwd=root, check=True, timeout=300)

    git("init", "-q")
    git("fetch", "--quiet", "--depth=1", "--no-tags",
        "https://github.com/Quirewise/" + root.name + ".git", sha)
    git("checkout", "--quiet", "--detach", sha)


def main():
    versions = json.loads(INTEGRATION_LOCK.read_text(encoding="utf-8"))
    ruleset = load_ruleset()
    expected = set(ruleset.baseline) | set(ruleset.peer_exports)
    actual = set(versions)
    if actual != expected:
        raise SystemExit("integration pins do not match the registered public package set: "
                         "missing %s; extra %s" % (sorted(expected - actual), sorted(actual - expected)))
    for name, sha in versions.items():
        if not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{40}", sha):
            raise SystemExit("integration pin for %s is not a full 40-hex commit" % name)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(checkout, sorted(versions.items())))
    print("checked out %d pinned integration repositories" % len(versions))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
