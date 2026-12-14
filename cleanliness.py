"""Caller-local dead branch and unused code inventory and incremental gate."""
import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess as sp
import tempfile

from engine import CALLERS, COMMENT, C_SUFFIX, git, sources
from runtime import LOCK, dependencies, fetch

WARNINGS = ['unreachable-code-aggressive', 'unused-function', 'unused-variable',
            'unused-label', 'unused-but-set-variable', 'unused-const-variable',
            'unused-local-typedef', 'unused-value', 'tautological-compare']
FLAGS = ['-fsyntax-only', '-fno-color-diagnostics', '-fno-caret-diagnostics',
         '-fdiagnostics-show-option', '-Wno-error', '-Werror=unknown-warning-option',
         *['-W' + rule for rule in WARNINGS]]
DIAG = re.compile(r'^(.+?):(\d+):(\d+): warning: (.*) \[-W([\w-]+)\]$')
DISABLED = re.compile(r'^[ \t]*#[ \t]*(?:if|elif)[ \t]*(?:0|\([ \t]*0[ \t]*\))[ \t]*$', re.M)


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
                yield node.lineno, 'py-constant-branch', f'Literal condition is always {truth}', 'review'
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
                    yield node.lineno, 'py-import', f'Check re-export or side effects of {name}', 'review'


def disabled_lines(text):
    # Keep physical lines for locations. Preserve quoted tokens as non-whitespace.
    def mask(match):
        token = match[0]
        return ('X' if token[0] in '\'"' else ' ') + '\n' * token.count('\n')
    clean = COMMENT.sub(mask, text)
    for match in DISABLED.finditer(clean):
        if not clean[:match.start()].endswith('\\\n'):
            yield clean.count('\n', 0, match.start()) + 1


def probe(cc):
    code = 'static int orphan(void){return 1;} int f(void){return 0;return 1;}'
    res = sp.run([cc, *FLAGS, '-x', 'c', '-'], input=code, text=True, capture_output=True, check=True)
    rules = {m[5] for line in res.stderr.splitlines() if (m := DIAG.match(line))}
    if 'unused-function' not in rules or not any(r.startswith('unreachable-code') for r in rules):
        raise RuntimeError('Clang did not produce the expected positive controls')


def compile_units(name, src, build, libraries, cc, tracked, add):
    opts = ['-DCMAKE_BUILD_TYPE=Debug', '-DBUILD_TESTING=ON', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
            f'-DCMAKE_C_COMPILER={cc}']
    if name == 'dist':
        opts.extend([f'-DQUIREWISE_WORKSPACE={libraries.parent}', '-DQUIREWISE_FLAVOR=full'])
    else:
        opts.extend(f'-DQUIREWISE_{d.upper().replace("-", "_")}_SOURCE_DIR={libraries}/quirewise-{d}'
                    for d in sorted(dependencies(name)))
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
            del args[index:index+2]
        args.remove('-c')
        res = sp.run([cc, *args, *FLAGS, '-H'], cwd=cwd, capture_output=True, text=True, timeout=120)
        if res.returncode:
            raise RuntimeError(f'{path} failed analysis\n{res.stderr[-1600:]}')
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


def scan(name, repo, rev, scratch, cc):
    files = {p: data.decode('utf-8-sig') for p, data in sources(repo, rev)
             if Path(p).suffix in C_SUFFIX | {'.py'}}
    findings = {}
    c_files = {p for p in files if p.endswith('.c')}
    py_files = sorted(p for p in files if p.endswith('.py'))
    if not c_files and not py_files:
        raise RuntimeError('No supported C or Python units')

    def add(path, line, rule, message, level, column=1):
        key = (path, line, column, rule, message)
        lines = files[path].splitlines()
        anchor = lines[line-1].strip() if 0 < line <= len(lines) else ''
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
        git(src, 'checkout', '--quiet', '--detach', rev)
        covered, included, count = compile_units(name, src, scratch / 'build', scratch.parent / 'libraries', cc, files, add)
    for path in sorted(c_files - set(covered) - set(included)):
        add(path, 0, 'outside-build', 'No standalone unit in this CMake configuration', 'review')
    return dict(revision=rev, compiled=covered, included=included, commands=count, tracked_c=len(c_files), python=py_files,
                findings=[findings[k] for k in sorted(findings)])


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


def audit(args, scratch, report):
    repo = args.candidate.resolve(strict=True)
    base, head = [git(repo, 'rev-parse', '--verify', '--end-of-options', r+'^{commit}').decode().strip()
                  for r in (args.base, 'HEAD')]
    report.update(revision=head, base=base)
    libraries = scratch / 'libraries'
    libraries.mkdir()
    if any(p.endswith('.c') for rev in (base, head) for p, _ in sources(repo, rev)):
        probe(args.cc)
        report['compiler'] = sp.check_output([args.cc, '--version'], text=True).splitlines()[0]
        deps = sorted(dependencies(args.package))
        report['pins'] = {d: LOCK[d] for d in deps}
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda d: fetch(libraries, d), deps))
    previous = scan(args.package, repo, base, scratch / 'base', args.cc)
    current = scan(args.package, repo, head, scratch / 'head', args.cc)
    report['failures'] = compare(previous, current)
    report.update(current, baseline=previous, status='regression' if report['failures'] else 'passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--base', required=True)
    parser.add_argument('--package', choices=sorted(CALLERS), required=True)
    parser.add_argument('--cc', default='clang-18')
    parser.add_argument('--out', type=Path, default=Path('cleanliness-results'))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    report = dict(package=args.package, status='incomplete')
    try:
        with tempfile.TemporaryDirectory(prefix='qw-clean-') as name:
            audit(args, Path(name), report)
    except Exception as exc:
        report['error'] = str(exc)[:2000]
        print('Incomplete analysis', report['error'])
    (args.out / 'cleanliness.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    lines = [f"## Code cleanliness — {report['status']}", '']
    if 'error' not in report:
        items = report['findings']
        lines += [f"{len(report['compiled'])} standalone + {len(report['included'])} included / {report['tracked_c']} tracked C files · "
                  f"{len(report['python'])} Python files · {len(items)} findings · "
                  f"{report['failures']} new failures", '']
        for f in sorted(items, key=lambda f: (not f['new'], f['level'])):
            location = f"{f['path']}:{f['line']}".replace('`', '')
            lines.append(f"- {'new' if f['new'] else 'existing'} · {f['level']} · `{f['rule']}` · `{location}`")
    lines.extend(['', 'See `cleanliness.json` in the caller artifact for diagnostic details and both revisions.', ''])
    (args.out / 'summary.md').write_text('\n'.join(lines), encoding='utf-8')
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            stream.write('\n'.join(lines[:60])+'\n')
    return int(report['status'] != 'passed')


if __name__ == '__main__':
    raise SystemExit(main())
