"""Read tracked Git blobs only.  Never import, configure or run a caller checkout."""
from __future__ import annotations

import posixpath
import re
import subprocess
from pathlib import PurePosixPath

C_SUFFIX = {".c", ".h", ".inc", ".inl", ".cpp", ".hpp", ".cc", ".cxx"}
SOURCE = C_SUFFIX | {".py", ".ps1", ".sh", ".cmake", ".rs", ".js", ".ts"}
COMMENT = re.compile(
    r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/''', re.S)
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"\n]+)[>"]', re.M)
LINK = re.compile(r'\btarget_link_libraries\s*\(\s*([^\s)]+)([^)]*)\)', re.I)
SHARED_TYPES = r'\b(?:struct|enum)\s+(Qw(?:Status|Error|RuntimeBuffer|PageDocument|PageImage|FormatId))\s*\{'


def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-C", str(root), *args], input=data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout


def packages(policy):
    # The trusted registry decides which packages exist; baseline_package marks the
    # reviewed public snapshot set.  Standalone repositories onboarded after the
    # snapshot are registered callers but do not belong to the historical baseline.
    pkgs = {name for name, profile in policy["repositories"].items()
            if profile.get("baseline_package")}
    callers = set(policy["repositories"])
    return pkgs, callers


def sources(root, ref):
    """Batch read by object ID.  Do not follow symlinks or apply checkout filters."""
    rows = []
    for record in git(root, "ls-tree", "-rz", ref).split(b"\0"):
        if not record:
            continue
        meta, raw = record.split(b"\t", 1)
        mode, _, oid = meta.split()
        path = PurePosixPath(raw.decode("utf-8"))
        if path.suffix.lower() not in SOURCE and path.name != "CMakeLists.txt":
            continue
        if mode not in (b"100644", b"100755"):
            raise ValueError("Unsupported source mode %r for %s" % (mode, path))
        rows.append((str(path), oid))
    if not rows:
        raise ValueError("No sources in %s at %s" % (root, ref))
    data = git(root, "cat-file", "--batch", data=b"".join(oid + b"\n" for _, oid in rows))
    offset = 0
    for path, oid in rows:
        end = data.index(b"\n", offset)
        actual, kind, size = data[offset:end].split()
        if actual != oid or kind != b"blob":
            raise ValueError("Missing source %s" % path)
        offset = end + 1 + int(size)
        yield path, data[end + 1:offset].replace(b"\r\n", b"\n")
        offset += 1


def alias(name, policy):
    name = name.lower().removeprefix("quirewise_")
    return policy["aliases"].get(name, name)


def links(text, domain, policy):
    # Union of literal declarations across build variants.  Ignore auxiliary tests.
    clean = re.sub(r'#\[\[.*?\]\]', '', text, flags=re.S)
    clean = re.sub(r'#[^\n]*', '', clean)
    if domain == "dist" and re.search(
            r'target_link_libraries\(quirewise_capi\s+PRIVATE\s+\$\{QW_CAPI_LIBS\}', clean):
        for entry in re.findall(r'(?:set|list)\(\s*(?:APPEND\s+)?QW_CAPI_LIBS\s+([^)]*)\)', clean):
            for name in re.findall(r'Quirewise::(\w+)', entry):
                yield alias(name, policy)
    for target, args in LINK.findall(clean):
        accepted = {"quirewise_" + domain,
                    "quirewise_" + domain + "_static",
                    "quirewise_" + domain + "_shared",
                    "quirewise_" + domain + "_ir",
                    "quirewise_" + domain + "_edit",
                    "quirewise" if domain == "cli" else "",
                    "quirewise_office_extras_impl" if domain == "office" else ""}
        if target not in accepted:
            continue
        for name in re.findall(r'\b(?:Quirewise::|quirewise_)(\w+)', args):
            name = alias(name, policy)
            if name != domain:
                yield name


def scan(package, files, policy):
    callers = packages(policy)[1]
    if package not in callers:
        raise ValueError("Unregistered package " + package)
    components = policy["components"]
    limit = policy["limits"]
    result = dict(files=0, large={}, exports=[], domains={}, issues={}, imports=[])
    for path, raw in files:
        p = PurePosixPath(path)
        domain = components.get(package, {}).get(p.parts[0], package)
        node = result["domains"].setdefault(domain, {"links": set(), "uses": set()})
        result["files"] += 1
        lines = raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
        if lines > limit["warn_lines"] or len(raw) > limit["bytes"]:
            result["large"][path] = [lines, len(raw)]
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            result["issues"]["UTF8 " + path] = 1
            continue
        if p.name == "CMakeLists.txt" or p.suffix == ".cmake":
            node["links"].update(links(text, domain, policy))
            continue
        if p.suffix.lower() not in C_SUFFIX:
            continue
        if "include/quirewise/" in path:
            result["exports"].append("quirewise/" + path.split("include/quirewise/", 1)[1])
        if set(p.parts[:-1]) & {"tests", "test", "examples", "tools", "fuzz", "fixtures"}:
            continue
        # Preserve physical lines in diagnostics, including continued directives.
        text = COMMENT.sub(
            lambda m: " " + "\n" * m[0].count("\n")
            if m[0].startswith("/") else m[0], text)
        logical = ""
        for number, line in enumerate(text.split("\n"), 1):
            if not logical:
                start = number
            if line.endswith("\\"):
                logical += line[:-1]
                continue
            match = INCLUDE.match(logical + line)
            logical = ""
            if not match:
                continue
            inc = match[1]
            inc = posixpath.normpath(inc.replace("\\", "/"))
            dest = posixpath.normpath(posixpath.join(str(p.parent), inc))
            if dest.startswith("../") or dest.startswith("/") or (
                    package in components and dest.split("/")[0] in components[package]
                    and dest.split("/")[0] != p.parts[0]):
                result["issues"]["ESCAPE %s -> %s" % (path, inc)] = 1
            if inc.endswith((".c", ".cpp", ".cc")):
                result["issues"]["INLINE-C %s -> %s" % (path, inc)] = 1
            if not inc.startswith("quirewise/") or inc.count("/") < 2:
                continue
            owner = alias(inc.split("/")[1], policy)
            if owner == domain:
                continue
            node["uses"].add(inc)
            result["imports"].append({
                "domain": domain, "owner": owner, "header": inc,
                "path": path, "line": start,
            })
            if "/internal/" in inc or "/private/" in inc or "/src/" in inc:
                key = "PRIVATE %s -> %s" % (domain, inc)
                result["issues"][key] = result["issues"].get(key, 0) + 1
        if domain != "types":
            for symbol in re.findall(SHARED_TYPES, text):
                result["issues"]["TYPE %s %s" % (path, symbol)] = 1
    for node in result["domains"].values():
        for key in node:
            node[key] = sorted(node[key])
    result["exports"].sort()
    return result


def snapshot(root, package, revision, policy):
    sha = git(root, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    return dict(sha=sha, **scan(package, sources(root, sha), policy))


def graph(state, policy):
    owners = {domain: pkg for pkg, repo in state.items() for domain in repo["domains"]}
    peer_exports = policy.get("peer_exports", {})
    edges, issues = {}, {}
    for pkg, repo in state.items():
        for issue, count in repo["issues"].items():
            issues["%s %s" % (pkg, issue)] = count
        for domain, node in repo["domains"].items():
            deps = set(node["links"])
            for header in node["uses"]:
                owner = alias(header.split("/")[1], policy)
                deps.add(owner)
                if owner not in node["links"]:
                    issues["UNDECLARED %s -> %s" % (domain, owner)] = 1
                if owner in owners:
                    if header not in state[owners[owner]]["exports"]:
                        issues["MISSING %s -> %s" % (domain, header)] = 1
                elif owner in peer_exports:
                    if header not in peer_exports[owner]:
                        issues["MISSING %s -> %s" % (domain, header)] = 1
                elif owner not in policy["external"]:
                    issues["MISSING %s -> %s" % (domain, header)] = 1
            for dep in deps:
                allowed = policy["allowed"].get(domain, policy["caller_only"].get(domain, []))
                if dep not in allowed:
                    issues["BOUNDARY %s -> %s" % (domain, dep)] = 1
            edges[domain] = sorted(deps)
    done = set()

    def visit(item, path):
        if item in path:
            issues["CYCLE " + " -> ".join(path[path.index(item):] + [item])] = 1
        elif item not in done:
            for dep in edges.get(item, []):
                visit(dep, path + [item])
            done.add(item)

    for domain in sorted(edges):
        visit(domain, [])
    return edges, issues


def consumers(edges, changed):
    reached = set(changed)
    while True:
        more = {name for name, deps in edges.items() if reached.intersection(deps)} - reached
        if not more:
            return sorted(reached - set(changed))
        reached.update(more)


def compare(before, after, policy):
    limit = policy["limits"]
    _, old = graph(before, policy)
    edges, now = graph(after, policy)
    failures = ["%s (%s -> %s)" % (key, old.get(key, 0), n)
                for key, n in now.items() if n > old.get(key, 0)]
    for pkg, repo in after.items():
        previous = before.get(pkg, {}).get("large", {})
        allowances = policy.get("overage_allowances", {}).get(pkg, {})
        for path, values in repo["large"].items():
            for i, unit in enumerate(("lines", "bytes")):
                allowance = allowances.get(path, [0, 0])[i]
                cap = max(limit[unit], previous.get(path, [0, 0])[i], allowance)
                if values[i] > cap:
                    failures.append("SIZE %s/%s %s %s > %s" % (pkg, path, values[i], unit, cap))
    return {
        "failures": sorted(failures),
        "debt": now,
        "edges": edges,
        "resolved": sorted(k for k in old if now.get(k, 0) < old[k]),
    }
