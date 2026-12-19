"""Materialize public fixtures from pinned owners for the protocol validator."""
import hashlib
import json
from pathlib import Path
import shutil
import sys


def collect(root, dest):
    root = root.resolve()
    lock = json.loads((root / "quirewise-cli/tests/conformance/corpus.lock.json").read_bytes())
    schema = json.loads((root / "quirewise-core/schema/corpus-manifest.schema.json").read_bytes())
    fields = schema["$defs"]["entry"]["properties"]
    dest.mkdir()
    owners = {}
    for name, record in lock["owner_manifests"].items():
        if name == "quirewise-pdg":
            print("Private provider excluded from the public corpus.")
            continue
        path = (root / name / record["path"]).resolve()
        if not path.is_relative_to(root) or hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
            raise ValueError("Invalid owner manifest: " + name)
        owners[name] = {e["id"]: e["path"] for e in json.loads(path.read_bytes())["entries"]}
    result = []
    for raw in lock["entries"]:
        name = raw["owner_repo"]
        if name == "quirewise-pdg" and raw["format"] in ("pdg", "pdz"):
            continue
        if owners[name][raw["id"]] != raw["path"]:
            raise ValueError("Fixture differs from its owner manifest")
        src = (root / name / raw["path"]).resolve()
        if not src.is_relative_to(root / name):
            raise ValueError("Fixture outside owner checkout")
        target = dest / src.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        entry = {key: raw[key] for key in fields if key in raw}
        entry["path"] = target.relative_to(dest).as_posix()
        result.append(entry)
    manifest = {"schema_version": lock["schema_version"], "entries": result}
    (dest / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    print("Collected %d public fixtures" % len(result))


if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]))
