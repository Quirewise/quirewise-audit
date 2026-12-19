"""Caller-local dead branch and unused code inventory and incremental gate.

Migrated from the original ``cleanliness.py``.  The checker is the same Clang
18 semantic-warning comparison; only the entry point, policy injection and
report/exit-code contract changed.  A missing compiler, build failure or empty
scan is an incomplete check (exit 2), never a pass.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess as sp
import tempfile

from . import TOOL_NAME, __version__
from . import audit_engine
from .config import report_config, resolve_config
from .paths import RUNTIME_LOCK
from .report import build_report, make_item, write_outputs
from .ruleset import RulesetError, load_ruleset
from . import runtime as runtime_mod

WARNINGS = ['unreachable-code-aggressive', 'unused-function', 'unused-variable',
            'unused-label', 'unused-but-set-variable', 'unused-const-variable',
            'unused-local-typedef', 'unused-value', 'tautological-compare']
FLAGS = ['-fsyntax-only', '-fno-color-diagnostics', '-fno-caret-diagnostics',
         '-fdiagnostics-show-option', '-Wno-error', '-Werror=unknown-warning-option',
         *['-W' + rule for rule in WARNINGS]]
DIAG = re.compile(r'^(.+?):(\d+):(\d+): warning: (.*) \[-W([\w-]+)\]$')
DISABLED = re.compile(r'^[ \t]*#[ \t]*(?:if|elif)[ \t]*(?:0|\([ \t]*0[ \t]*\))[ \t]*$', re.M)

P07_TITLE = "Dead code, dead branches and build coverage (cleanliness)"


def python_issues(text, path):
    tree = ast.parse(text, filename=path)
    ends = (ast.Return, ast.Raise, ast.Break, ast.Continue)

    def terminal(stmt):
        if isinstance(stmt, ends):
            return True
        return (isinstance(stmt, ast.If) and stmt.orelse and
                terminal(stmt.body[-1]) and terminal(stmt.orelse[-1]))

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While, ast.IfExp)) and isinstance(node.test, ast.Constant):
            truth = bool(node.test.value)
            if not truth or (node.orelse and not isinstance(node, ast.While)):
                yield node.lineno, 'py-constant-branch', 'Literal condition is always %s' % truth, 'review'
        for _, suite in ast.iter_fields(node):
            if isinstance(suite, list) and suite and isinstance(suite[0], ast.stmt):
                for prev, stmt in zip(suite, suite[1:]):
                    if terminal(prev):
                        yield stmt.lineno, 'py-unreachable', 'Unreachable statement after control transfer', 'gate'
                        break
    used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == '__all__' for t in targets):
                if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                    used.update(x.value for x in node.value.elts if isinstance(x, ast.Constant))
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)) and getattr(node, 'module', '') != '__future__':
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                if name != '*' and name not in used and alias.asname != alias.name:
                    yield node.lineno, 'py-import', 'Check re-export or side effects of %s' % name, 'review'


def disabled_lines(text):
    # Keep physical lines for locations. Preserve quoted tokens as non-whitespace.
    def mask(match):
        token = match[0]
        return ('X' if token[0] in '\'"' else ' ') + '\n' * token.count('\n')
    clean = audit_engine.COMMENT.sub(mask, text)
    for match in DISABLED.finditer(clean):
        if not clean[:match.start()].endswith('\\\n'):
            yield clean.count('\n', 0, match.start()) + 1


def probe(cc):
    code = 'static int orphan(void){return 1;} int f(void){return 0;return 1;}'
    res = sp.run([cc, *FLAGS, '-x', 'c', '-'], input=code, text=True, capture_output=True, check=True)
    rules = {m[5] for line in res.stderr.splitlines() if (m := DIAG.match(line))}
    if 'unused-function' not in rules or not any(r.startswith('unreachable-code') for r in rules):
        raise RuntimeError('Clang did not produce the expected positive controls')


def compile_units(name, src, build, libraries, cc, tracked, add, policy, lock):
    opts = ['-DCMAKE_BUILD_TYPE=Debug', '-DBUILD_TESTING=ON', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
            '-DCMAKE_C_COMPILER=%s' % cc]
    if name == 'dist':
        opts.extend(['-DQUIREWISE_WORKSPACE=%s' % libraries.parent, '-DQUIREWISE_FLAVOR=full'])
    else:
        opts.extend(runtime_mod.source_options(libraries, sorted(runtime_mod.dependencies(name, policy, lock))))
    sp.run(['cmake', '-G', 'Unix Makefiles', '-S', src / 'build' if name == 'dist' else src,
            '-B', build, *opts], check=True, timeout=240)
    database = json.loads((build / 'compile_commands.json').read_bytes())
    covered, included = set(), set()
    commands = 0
    for row in database:
        cwd = Path(row['directory'])
        unit = (cwd / row['file']).resolve()
        if not unit.is_relative_to(src) or unit.suffix != '.c':
            continue
        path = unit.relative_to(src).as_posix()
        if path not in tracked:
            continue
        args = shlex.split(row['command'])[1:]
        # Keep CMake's definitions, standard, include paths and feature flags.
        if '-o' in args:
            index = args.index('-o')
            del args[index:index + 2]
        args.remove('-c')
        res = sp.run([cc, *args, *FLAGS, '-H'], cwd=cwd, capture_output=True, text=True, timeout=120)
        if res.returncode:
            raise RuntimeError('%s failed analysis\n%s' % (path, res.stderr[-1600:]))
        for line in res.stderr.splitlines():
            if inc := re.fullmatch(r'\.+ (.+\.c)', line):
                child = (cwd / inc[1]).resolve()
                if child.is_relative_to(src) and child.relative_to(src).as_posix() in tracked:
                    included.add(child.relative_to(src).as_posix())
                continue
            m = DIAG.match(line)
            if not m or not (m[5] in WARNINGS or m[5].startswith(('unreachable-code', 'tautological-'))):
                continue
            owner = (cwd / m[1]).resolve()
            if not owner.is_relative_to(src):
                continue
            file = owner.relative_to(src).as_posix()
            if file in tracked:
                level = 'review' if m[5].startswith('tautological-') or not file.endswith('.c') else 'gate'
                add(file, int(m[2]), m[5], m[4], level, int(m[3]))
        commands += 1
        covered.add(path)
    if not covered:
        raise RuntimeError('No tracked C translation units analyzed')
    return sorted(covered), sorted(included - covered), commands


def scan(name, repo, rev, scratch, cc, policy, lock):
    files = {p: data.decode('utf-8-sig') for p, data in audit_engine.sources(repo, rev)
             if Path(p).suffix in audit_engine.C_SUFFIX | {'.py'}}
    findings = {}
    c_files = {p for p in files if p.endswith('.c')}
    py_files = sorted(p for p in files if p.endswith('.py'))
    if not c_files and not py_files:
        raise RuntimeError('No supported C or Python units')

    def add(path, line, rule, message, level, column=1):
        key = (path, line, column, rule, message)
        lines = files[path].splitlines()
        anchor = lines[line - 1].strip() if 0 < line <= len(lines) else ''
        fingerprint = hashlib.sha256(json.dumps([path, rule, message, anchor]).encode()).hexdigest()
        findings[key] = dict(path=path, line=line, column=column, rule=rule, message=message,
                             level=level, fingerprint=fingerprint)

    for path, text in files.items():
        if path.endswith('.py'):
            for issue in python_issues(text, path):
                add(path, *issue)
        else:
            for line in disabled_lines(text):
                add(path, line, 'cpp-disabled', 'Explicitly disabled preprocessor branch', 'review')
    covered, included, count = [], [], 0
    if c_files:
        src = scratch / 'source'
        sp.run(['git', 'clone', '--quiet', '--no-checkout', '--local', '--no-hardlinks', repo, src], check=True)
        audit_engine.git(src, 'checkout', '--quiet', '--detach', rev)
        covered, included, count = compile_units(name, src, scratch / 'build', scratch.parent / 'libraries',
                                                 cc, files, add, policy, lock)
    for path in sorted(c_files - set(covered) - set(included)):
        add(path, 0, 'outside-build', 'No standalone unit in this CMake configuration', 'review')
    return dict(revision=rev, compiled=covered, included=included, commands=count, tracked_c=len(c_files),
                python=py_files, findings=[findings[k] for k in sorted(findings)])


def compare(base, head):
    remaining = Counter(f['fingerprint'] for f in base['findings'])
    failures = 0
    lost = set(base['compiled']) | set(base.get('included', []))
    for f in head['findings']:
        key = f['fingerprint']
        f['new'] = remaining[key] == 0
        if not f['new']:
            remaining[key] -= 1
        if f['rule'] == 'outside-build' and f['path'] in lost:
            f['level'] = 'gate'
        failures += int(f['new'] and f['level'] == 'gate')
    return failures


def _audit(args, scratch, report, policy, lock):
    repo = Path(args.candidate).resolve(strict=True)
    base, head = [audit_engine.git(repo, 'rev-parse', '--verify', '--end-of-options', r + '^{commit}').decode().strip()
                  for r in (args.base, 'HEAD')]
    report.update(revision=head, base=base)
    libraries = scratch / 'libraries'
    libraries.mkdir()
    if any(p.endswith('.c') for rev in (base, head) for p, _ in audit_engine.sources(repo, rev)):
        probe(args.cc)
        report['compiler'] = sp.check_output([args.cc, '--version'], text=True).splitlines()[0]
        deps = sorted(runtime_mod.dependencies(args.package, policy, lock))
        report['pins'] = {d: lock[d] for d in deps}
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda d: runtime_mod.fetch(libraries, d, lock), deps))
    previous = scan(args.package, repo, base, scratch / 'base', args.cc, policy, lock)
    current = scan(args.package, repo, head, scratch / 'head', args.cc, policy, lock)
    report['failures'] = compare(previous, current)
    report.update(current, baseline=previous, status='regression' if report['failures'] else 'passed')


def run_cleanliness(package, candidate, base, out_dir, ruleset_path=None,
                    baseline_path=None, config_path=None, phase="merge",
                    cc="clang-18", candidate_sha=None):
    """Run the dead-code job and return a unified report dictionary."""
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=None)
    repo_path = Path(candidate)
    candidate_sha = candidate_sha or "unbound"
    try:
        head_sha = audit_engine.git(repo_path, 'rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}').decode().strip() if repo_path.exists() else candidate_sha
    except Exception:
        head_sha = candidate_sha
    base_sha = None
    try:
        base_sha = audit_engine.git(repo_path, 'rev-parse', '--verify', '--end-of-options', base + '^{commit}').decode().strip()
        head_sha = audit_engine.git(repo_path, 'rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}').decode().strip()
    except Exception:
        pass
    lock = json.loads(RUNTIME_LOCK.read_text(encoding='utf-8'))

    def finish(status, findings=None, code=None, extra_detail=None, executed=True):
        item = make_item("P07", P07_TITLE, "conditional", status,
                         findings=findings or [], details=extra_detail or {},
                         code=code, executed=executed)
        report = build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="cleanliness",
            phase=phase, package=package,
            repo=config["profile"].get("repo", "quirewise-" + package),
            candidate_sha=head_sha, base_sha=base_sha,
            ruleset=ruleset.report_metadata(), config=report_config(config),
            environment={"checker": "quirewise_check.cleanliness", "compiler": cc},
            items=[item],
        )
        if out_dir:
            write_outputs(out_dir, report)
        return report

    if config["errors"]:
        mandatory = [e for e in config["errors"] if e["severity"] == "violation"]
        messages = ["%s: %s" % (e["code"], e["message"]) for e in config["errors"]]
        if mandatory:
            return finish("violated", messages, "MANDATORY_DISABLED")
        return finish("incomplete", messages, config["errors"][0]["code"], executed=False)

    if not repo_path.exists():
        return finish("incomplete", ["REPO_MISSING: repository path does not exist"], "REPO_MISSING", executed=False)
    if not base:
        return finish("incomplete", ["BASE_MISSING: cleanliness requires --base"], "BASE_MISSING", executed=False)

    result = {"package": package, "status": "incomplete"}
    scratch_parent = Path(out_dir) if out_dir else None
    try:
        with tempfile.TemporaryDirectory(prefix='qw-clean-') as name:
            args = argparse.Namespace(package=package, candidate=str(repo_path), base=base, cc=cc)
            _audit(args, Path(name), result, ruleset.policy(), lock)
    except Exception as exc:
        result['error'] = str(exc)[:2000]
    if 'error' in result:
        findings = ["CHECK_INCOMPLETE: " + str(result['error'])[:300]]
        return finish("incomplete", findings, "CHECK_INCOMPLETE",
                      {"details": {"error": result['error'][:500], "status": result['status']}},
                      executed=False)
    failures = int(result.get('failures', 0))
    gate_findings = [f for f in result.get('findings', []) if f.get('new') and f.get('level') == 'gate']
    if failures:
        findings = ["%s:%s %s %s" % (f['path'], f['line'], f['rule'], f['message'])
                    for f in gate_findings[:100]]
        item_status = "violated"
        code = None
    else:
        findings = []
        item_status = "passed"
        code = None
    detail = {
        "status": result.get('status'),
        "failures": failures,
        "compiled": result.get('compiled', []),
        "included": result.get('included', []),
        "commands": result.get('commands', 0),
        "tracked_c": result.get('tracked_c', 0),
        "python": result.get('python', []),
        "findings_count": len(result.get('findings', [])),
        "review_count": sum(1 for f in result.get('findings', []) if f.get('level') == 'review'),
        "compiler": result.get('compiler'),
        "pins": result.get('pins', {}),
        "base": result.get('base'),
        "revision": result.get('revision'),
    }
    item = make_item("P07", P07_TITLE, "conditional", item_status,
                     findings=findings, details=detail, code=code)
    report = build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="cleanliness",
        phase=phase, package=package,
        repo=config["profile"].get("repo", "quirewise-" + package),
        candidate_sha=result.get('revision') or head_sha, base_sha=result.get('base') or base_sha,
        ruleset=ruleset.report_metadata(), config=report_config(config),
        environment={"checker": "quirewise_check.cleanliness", "compiler": cc},
        items=[item], extra={"cleanliness": detail},
    )
    if out_dir:
        write_outputs(out_dir, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--base', required=True)
    parser.add_argument('--package', required=True)
    parser.add_argument('--cc', default='clang-18')
    parser.add_argument('--out', type=Path, default=None)
    parser.add_argument('--ruleset', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--phase', default='merge')
    args = parser.parse_args(argv)
    report = run_cleanliness(args.package, args.candidate, args.base, args.out,
                             args.ruleset, args.baseline, args.config, args.phase, args.cc)
    return report['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
