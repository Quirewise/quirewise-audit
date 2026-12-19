#!/usr/bin/env python3
"""Refresh the reviewed public exports snapshot for non-baseline repositories.

The structural engine checks peer dependencies against the reviewed baseline
for snapshot packages.  Standalone repositories onboarded after the baseline
(e.g. codec repositories) are not in the historical baseline, so their public
exports used for cross-repository header checks come from this reviewed
snapshot, keyed by package and committed SHA.  Re-run this helper after a peer
repository's public headers change; the snapshot SHA is recorded in every
report and verified against the pinned tool commit by the gate.

Usage:
    PYTHONPATH=src python3 scripts/refresh_peer_exports.py --root ../libraries
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quirewise_check.audit_engine import snapshot  # noqa: E402
from quirewise_check.paths import DATA_DIR  # noqa: E402
from quirewise_check.ruleset import load_ruleset  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="directory containing quirewise-<package> checkouts")
    parser.add_argument("--ref", default="HEAD", help="revision to snapshot (default HEAD)")
    parser.add_argument("--output", type=Path, default=DATA_DIR / "peer-exports.json")
    args = parser.parse_args(argv)
    ruleset = load_ruleset()
    package_list = sorted(
        name for name, profile in ruleset.repositories.items()
        if not profile.get("baseline_package") and profile.get("visibility") == "public"
    )
    policy = ruleset.policy()
    output = {
        "schema_version": "1.0",
        "note": ("Reviewed public exports snapshot for registered non-baseline repositories. "
                 "Refresh with scripts/refresh_peer_exports.py when peer public headers change; "
                 "the gate binds this snapshot SHA together with the ruleset."),
        "packages": {},
    }
    for name in package_list:
        repo = args.root / ("quirewise-" + name)
        if not (repo / ".git").exists():
            raise SystemExit("missing checkout for %s: %s" % (name, repo))
        state = snapshot(repo, name, args.ref, policy)
        output["packages"][name] = {
            "repo": ruleset.repositories[name]["repo"],
            "sha": state["sha"],
            "exports": state["exports"],
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("wrote %s for %d packages" % (args.output, len(package_list)))
    for name, entry in output["packages"].items():
        print("  %-8s %s exports=%d" % (name, entry["sha"][:12], len(entry["exports"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
