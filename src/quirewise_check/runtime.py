"""Linux leak gate.  Migrated from the original ``runtime.py`` with policy
injection and the unified report/exit-code contract.

Missing detector, missing fixtures, failed build, empty test run or missing
required regression is an incomplete check (exit 2).  Detected leaks and
failing tests are rule violations (exit 1).  Positive controls are run in a
separate process and never enter project logs.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import zipfile

from . import TOOL_NAME, __version__
from . import audit_engine
from .config import report_config, resolve_config
from .paths import RUNTIME_LOCK
from .report import build_report, make_item, write_outputs
from .ruleset import load_ruleset

P08_TITLE = "Native heap leak detection (runtime)"
LOCK = json.loads(RUNTIME_LOCK.read_text(encoding='utf-8'))
INITIAL_POLICY = load_ruleset().policy()
POLICY = INITIAL_POLICY
FLAG = '-fsanitize=leak'
MARKER = 'LeakSanitizer: detected memory leaks'
FIXTURE_FILES = ('tests/fixtures/ci/office/attachments.eml', 'tests/fixtures/ci/office/align.hwpx')


def _policy(policy):
    global POLICY
    if policy is not None:
        POLICY = policy
    return POLICY


def _lock(lock):
    return LOCK if lock is None else lock


def dependencies(name, policy=None, lock=None):
    policy = _policy(policy)
    lock = _lock(lock)
    owners = {domain: package for package, components in policy['components'].items()
              for domain in components.values()}
    seen = set()
    todo = [name]
    while todo:
        node = todo.pop()
        if node in seen or node in policy['external'] and node != name:
            continue
        seen.add(node)
        # A component domain is built and pinned through the repository that owns it.
        if node in owners:
            todo.append(owners[node])
        todo.extend(policy['allowed'].get(node, policy['caller_only'].get(node, [])))
        todo.extend(policy['components'].get(node, {}).values())
    return (seen & set(lock)) - {name}


def source_options(root, deps):
    """CMake source directory overrides, including QUIREWISE_PDF_SDK_SOURCE_DIR."""
    return ['-DQUIREWISE_%s_SOURCE_DIR=%s/quirewise-%s' % (n.upper().replace('-', '_'), root, n)
            for n in deps]


def fetch(root, name, lock=None, policy=None):
    lock = _lock(lock)
    policy = _policy(policy)
    sha = lock[name]
    if name not in set(policy['allowed']) or not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('Unexpected public dependency')
    dest = root / ('quirewise-' + name)
    dest.mkdir()
    for args in (['init', '-q'], ['fetch', '--quiet', '--depth=1', '--no-tags',
                  'https://github.com/Quirewise/quirewise-%s.git' % name, sha],
                 ['checkout', '--quiet', '--detach', sha]):
        sp.run(['git', *args], cwd=dest, check=True, timeout=180)


def needs_fixtures(name, policy=None):
    """Office's extras test reads sibling conformance samples; include indirect builders."""
    return name == 'office' or 'office' in dependencies(name, policy)


def office_source(root):
    return root / 'quirewise-office'


def fixture_directory(root):
    return office_source(root)


def source_directory(name, candidate, root):
    if name == 'office':
        return office_source(root)
    return candidate


def fixture_problem(rel, path):
    if path.is_symlink() or not path.is_file():
        return 'missing'
    data = path.read_bytes()
    if not data:
        return 'empty'
    if rel.endswith('.eml') and (b'Subject:' not in data or b'multipart/mixed' not in data):
        return 'not a MIME multipart message'
    if rel.endswith('.hwpx') and not zipfile.is_zipfile(path):
        return 'not an HWPX package'
    return None


def stage_source(name, candidate, root):
    """Place the caller checkout in the workspace; Office needs a real sibling layout."""
    dest = root / ('quirewise-' + name)
    if name != 'office':
        dest.symlink_to(candidate, target_is_directory=True)
        return dest
    # Use a writable copy for the Office test suite.
    shutil.copytree(candidate, dest, copy_function=shutil.copyfile,
                    ignore=shutil.ignore_patterns('.git'))
    for directory, _, files in os.walk(dest):
        os.chmod(directory, 0o755)
        for filename in files:
            os.chmod(os.path.join(directory, filename), 0o644)
    return dest


def stage_fixtures(name, root, result, lock=None, policy=None):
    """Require Office-owned samples in the caller or pinned dependency checkout."""
    lock = _lock(lock)
    policy = _policy(policy)
    if not needs_fixtures(name, policy):
        return
    revision = lock.get('office')
    if 'office' not in policy['allowed'] or not re.fullmatch('[0-9a-f]{40}', revision or ''):
        raise ValueError('Unexpected public Office revision')
    office = fixture_directory(root)
    if name == 'office':
        revision = result.get('revision') or 'caller checkout'
    elif not office.exists():
        fetch(root, 'office', lock, policy)
    info = {'revision': revision, 'directory': str(office), 'files': {}, 'missing': []}
    result['fixtures'] = info
    for rel in FIXTURE_FILES:
        path = office / rel
        problem = fixture_problem(rel, path)
        if problem:
            info['missing'].append({'path': str(path), 'reason': problem})
            continue
        data = path.read_bytes()
        info['files'][rel] = {'path': str(path), 'bytes': len(data),
                              'sha256': hashlib.sha256(data).hexdigest()}
    if info['missing']:
        result['fixture_errors'] = [item['path'] for item in info['missing']]
        raise RuntimeError('Required conformance fixtures missing: ' +
                           ', '.join(result['fixture_errors']))


def probe(cc, scratch):
    # The positive control is a separate process and never enters project logs.
    binary = scratch / 'control'
    code = '''#include <stdlib.h>
int main(int argc, char **argv) {
    void *p = malloc(73);
    if (!p) return 2;
    if (argc == 1) free(p);
    return 0;
}
'''
    sp.run([cc, '-O0', '-g', '-no-pie', FLAG, '-x', 'c', '-', '-o', binary],
           input=code, text=True, check=True)
    env = dict(os.environ, LSAN_OPTIONS='exitcode=23:detect_leaks=1')
    for args, expected in (([], 0), (['leak'], 23)):
        run = sp.run([binary, *args], env=env, capture_output=True, text=True, timeout=30)
        if run.returncode != expected or (MARKER in run.stderr) != bool(expected):
            raise RuntimeError('Leak detector self-test failed: ' + run.stderr[:500])

    controls = scratch / 'controls'
    controls.mkdir()
    env['LSAN_OPTIONS'] += ':log_path=%s/lsan' % controls
    sp.run([binary, 'leak'], env=env, capture_output=True, timeout=30)
    leaks, errors = inspect_logs(controls)
    if errors or len(leaks) != 1 or leaks[0]['bytes'] != 73:
        raise RuntimeError('Failed to collect child-process leak report')


def inspect_logs(out):
    findings, errors = [], []
    for path in sorted(Path(out).glob('lsan.*')):
        if path.is_symlink() or not path.is_file():
            raise ValueError('Invalid diagnostic file')
        text = path.read_text(encoding='utf-8', errors='replace')
        if MARKER in text:
            match = re.search(r'SUMMARY: .*?(\d+) byte\(s\) leaked in (\d+) allocation', text)
            findings.append({'log': path.name, 'bytes': int(match[1]) if match else None,
                             'allocations': int(match[2]) if match else None})
        elif text.strip():
            errors.append(path.name)
    return findings, errors


def check_tests(junit):
    import xml.etree.ElementTree as ET
    cases = list(ET.parse(junit).iter('testcase'))
    ran = [case for case in cases if case.find('skipped') is None and
           case.get('status') not in ('notrun', 'disabled')]
    if not ran:
        raise RuntimeError('No CTest cases executed')
    return [case.get('name') for case in ran]


def require_ir_tests(tests):
    required = {'quirewise_ir_' + name + '_test' for name in (
        'core', 'transaction', 'memory', 'text', 'binary', 'interchange', 'io_memory', 'vector', 'cpp')}
    required.add('quirewise_ir_install_consumer')
    missing = sorted(required - set(tests))
    if missing:
        raise RuntimeError('Missing IR regressions: ' + ', '.join(missing))


def verdict(result, leaks, errors):
    """Missing inputs or invalid diagnostics make a run incomplete before anything else."""
    if 'error' in result or errors or result.get('fixture_errors'):
        return 'incomplete'
    if leaks:
        return 'leaks'
    if result.get('ctest_exit') or result.get('corpus_exit'):
        return 'tests failed'
    return 'passed'


def install_providers(root, deps, options):
    scratch = root.parent
    # HEIF and its providers export installed CMake packages.
    prefix = scratch / 'prefix'
    for dep in ('av1', 'hevc', 'heif'):
        if dep not in deps:
            continue
        dep_build = scratch / ('build-' + dep)
        sp.run(['cmake', '-S', root / ('quirewise-' + dep), '-B', dep_build,
                *options, '-DBUILD_TESTING=OFF', '-DCMAKE_PREFIX_PATH=%s' % prefix],
               check=True)
        sp.run(['cmake', '--build', dep_build, '--parallel', '3'], check=True)
        sp.run(['cmake', '--install', dep_build, '--prefix', prefix], check=True)
    return prefix


def audit(name, candidate, out, scratch, result, cc, policy=None, lock=None):
    policy = _policy(policy)
    lock = _lock(lock)
    result['stage'] = 'detector self-test'
    probe(cc, scratch)
    result['control'] = 'clean and leaking processes verified'
    root = scratch / 'libraries'
    root.mkdir()
    stage_source(name, candidate, root)
    result['stage'] = 'dependencies'
    deps = sorted(dependencies(name, policy, lock))
    result['pins'] = {n: lock[n] for n in deps}
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda n: fetch(root, n, lock, policy), deps))
    result['stage'] = 'fixtures'
    stage_fixtures(name, root, result, lock, policy)
    build = scratch / 'build'
    src = source_directory(name, candidate, root)
    options = ['-DCMAKE_BUILD_TYPE=Debug', '-DBUILD_TESTING=ON', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
               '-DCMAKE_C_COMPILER=%s' % cc, '-DCMAKE_C_FLAGS=%s -g -O1 -fno-omit-frame-pointer' % FLAG,
               '-DCMAKE_EXE_LINKER_FLAGS=%s -no-pie' % FLAG, '-DCMAKE_SHARED_LINKER_FLAGS=%s' % FLAG]
    options += source_options(root, deps)
    if name == 'cli':
        options += ['-DQUIREWISE_LIBRARIES_DIR=%s' % root,
                    '-DQUIREWISE_CORE_SCHEMA_DIR=%s/quirewise-core/schema' % root]
    prefix = install_providers(root, deps, options[:7])
    options.append('-DCMAKE_PREFIX_PATH=%s' % prefix)
    result['stage'] = 'configure'
    sp.run(['cmake', '-G', 'Unix Makefiles', '-S', src, '-B', build, *options], check=True)
    commands = json.loads((build / 'compile_commands.json').read_bytes())
    units = [row for row in commands if row['file'].endswith('.c')]
    if not units or any(FLAG not in row['command'] for row in units):
        raise RuntimeError('Missing leak flags in C compilation database')
    result['c_units'] = len(units)
    result['stage'] = 'build'
    sp.run(['cmake', '--build', build, '--parallel', '3'], check=True)
    linked = [path for path in build.rglob('link.txt') if path.is_file()
              and FLAG in path.read_text(encoding='utf-8')]
    if not linked:
        raise RuntimeError('No link command carries the leak detector')
    result['instrumented_links'] = len(linked)
    result['stage'] = 'test'
    env = dict(os.environ, LSAN_OPTIONS='detect_leaks=1:exitcode=23:log_path=%s/lsan' % out)
    junit = out / 'ctest.xml'
    test = sp.run(['ctest', '--test-dir', build, '--no-tests=error', '--output-on-failure',
                   '--timeout', '240', '--parallel', '2', '--output-junit', junit], env=env)
    result['ctest_exit'] = test.returncode
    result['tests'] = check_tests(junit)
    if name == 'ir':
        require_ir_tests(result['tests'])
    if name == 'pdf-sdk':
        if 'quirewise_pdf_view_leak_test' not in result['tests']:
            raise RuntimeError('PDF open/close regression did not run')
    if needs_fixtures(name, policy) and 'quirewise_office_extras' not in result['tests']:
        raise RuntimeError('Office extras regression did not run')
    if name == 'cli' and 'quirewise_cli_conformance' not in result['tests']:
        raise RuntimeError('CLI corpus regression did not run')
    result['stage'] = 'complete'


def run_runtime(package, candidate, out_dir, ruleset_path=None, baseline_path=None,
                config_path=None, phase="merge", cc="gcc", candidate_sha=None):
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=None)
    repo_path = Path(candidate).resolve(strict=True) if Path(candidate).exists() else Path(candidate)
    lock = LOCK
    policy = ruleset.policy()
    try:
        head_sha = audit_engine.git(repo_path, 'rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}').decode().strip()
    except Exception:
        head_sha = candidate_sha or "unbound"
    out = Path(out_dir).resolve() if out_dir else Path(tempfile.mkdtemp(prefix='qw-runtime-out-'))
    out.mkdir(parents=True, exist_ok=True)

    def finish(status, findings=None, code=None, detail=None, executed=True):
        item = make_item("P08", P08_TITLE, "conditional", status,
                         findings=findings or [], details=detail or {},
                         code=code, executed=executed)
        report = build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="runtime",
            phase=phase, package=package,
            repo=config["profile"].get("repo", "quirewise-" + package),
            candidate_sha=head_sha, base_sha=None,
            ruleset=ruleset.report_metadata(), config=report_config(config),
            environment={"checker": "quirewise_check.runtime", "compiler": cc,
                         "platform": sys.platform},
            items=[item],
        )
        if out_dir:
            write_outputs(out, report)
        return report

    if config["errors"]:
        mandatory = [e for e in config["errors"] if e["severity"] == "violation"]
        messages = ["%s: %s" % (e["code"], e["message"]) for e in config["errors"]]
        if mandatory:
            return finish("violated", messages, "MANDATORY_DISABLED")
        return finish("incomplete", messages, config["errors"][0]["code"], executed=False)
    if not repo_path.exists():
        return finish("incomplete", ["REPO_MISSING: repository path does not exist"], "REPO_MISSING", executed=False)

    result = {'package': package, 'revision': head_sha, 'tests': [], 'stage': 'init'}
    try:
        with tempfile.TemporaryDirectory(prefix='qw-leaks-') as temp:
            audit(package, repo_path, out, Path(temp), result, cc, policy, lock)
    except Exception as exc:
        result['error'] = str(exc)[:2000]
    found, errors = inspect_logs(out)
    result.update(leaks=found, detector_errors=errors)
    status = verdict(result, found, errors)
    result['status'] = status
    detail = {
        "runtime_status": status,
        "stage": result.get('stage'),
        "tests": result.get('tests', []),
        "ctest_exit": result.get('ctest_exit'),
        "c_units": result.get('c_units'),
        "instrumented_links": result.get('instrumented_links'),
        "leaks": found,
        "detector_errors": errors,
        "pins": result.get('pins', {}),
        "error": result.get('error'),
        "fixture_errors": result.get('fixture_errors', []),
    }
    findings = []
    if status == 'incomplete':
        reasons = []
        if result.get('error'):
            reasons.append(result['error'][:400])
        if errors:
            reasons.append("detector errors: " + ", ".join(errors[:10]))
        if result.get('fixture_errors'):
            reasons.append("fixture errors: %d" % len(result['fixture_errors']))
        findings = ["CHECK_INCOMPLETE: " + reason for reason in reasons] or ["CHECK_INCOMPLETE"]
        item_status = "incomplete"
        code = "CHECK_INCOMPLETE"
    elif status == 'leaks':
        findings = ["LeakSanitizer report %s (%s bytes, %s allocation(s))" % (
            leak['log'], leak.get('bytes'), leak.get('allocations')) for leak in found]
        item_status = "violated"
        code = None
    elif status == 'tests failed':
        findings = ["CTest failed with exit code %s" % result.get('ctest_exit')]
        if result.get('corpus_exit'):
            findings.append("corpus run failed with exit code %s" % result.get('corpus_exit'))
        item_status = "violated"
        code = None
    else:
        item_status = "passed"
        code = None
    item = make_item("P08", P08_TITLE, "conditional", item_status,
                     findings=findings, details=detail, code=code)
    report = build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="runtime",
        phase=phase, package=package,
        repo=config["profile"].get("repo", "quirewise-" + package),
        candidate_sha=head_sha, base_sha=None,
        ruleset=ruleset.report_metadata(), config=report_config(config),
        environment={"checker": "quirewise_check.runtime", "compiler": cc,
                     "platform": sys.platform},
        items=[item], extra={"runtime": detail},
    )
    if out_dir:
        write_outputs(out, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, default=None)
    parser.add_argument('--cc', default='gcc')
    parser.add_argument('--ruleset', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--phase', default='merge')
    args = parser.parse_args(argv)
    report = run_runtime(args.package, args.candidate, args.out, args.ruleset,
                         args.baseline, args.config, args.phase, args.cc)
    return report['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
