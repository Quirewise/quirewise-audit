"""Linux leak gate. All project inputs live in a disposable CI workspace."""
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
import xml.etree.ElementTree as ET
import zipfile

from engine import CALLERS, PACKAGES, POLICY, HERE

LOCK = json.loads((HERE / 'runtime-lock.json').read_text(encoding='utf-8'))
INTEGRATION = {'dist', 'workspace', 'conformance'}
FLAG = '-fsanitize=leak'
MARKER = 'LeakSanitizer: detected memory leaks'
FIXTURE_FILES = ('corpus/ci/office/attachments.eml', 'corpus/ci/office/align.hwpx')
COMPONENT_OWNERS = {domain: package for package, components in POLICY['components'].items()
                    for domain in components.values()}


def dependencies(name):
    if name in INTEGRATION:
        return PACKAGES - {name}
    seen = set()
    todo = [name]
    while todo:
        node = todo.pop()
        if node in seen or node in POLICY['external'] and node != name:
            continue
        seen.add(node)
        # A component domain is built and pinned through the repository that owns it.
        if node in COMPONENT_OWNERS:
            todo.append(COMPONENT_OWNERS[node])
        todo.extend(POLICY['allowed'].get(node, POLICY['caller_only'].get(node, [])))
        todo.extend(POLICY['components'].get(node, {}).values())
    return (seen & PACKAGES) - {name}


def source_options(root, deps):
    """CMake source directory overrides, including QUIREWISE_PDF_SDK_SOURCE_DIR."""
    return [f'-DQUIREWISE_{n.upper().replace("-", "_")}_SOURCE_DIR={root}/quirewise-{n}'
            for n in deps]


def fetch(root, name):
    sha = LOCK[name]
    if name not in PACKAGES or not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('Unexpected public dependency')
    dest = root / ('quirewise-' + name)
    dest.mkdir()
    for args in (['init', '-q'], ['fetch', '--quiet', '--depth=1', '--no-tags',
                  f'https://github.com/Quirewise/quirewise-{name}.git', sha],
                 ['checkout', '--quiet', '--detach', sha]):
        sp.run(['git', *args], cwd=dest, check=True, timeout=180)


def needs_fixtures(name):
    """Office's extras test reads sibling conformance samples; include indirect builders."""
    return name == 'office' or 'office' in dependencies(name)


def office_source(root):
    return root / 'quirewise-office'


def fixture_directory(root):
    # quirewise-office/CMakeLists.txt reads ${CMAKE_CURRENT_SOURCE_DIR}/../quirewise-conformance.
    return root / 'quirewise-conformance'


def source_directory(name, candidate, root):
    if name in INTEGRATION:
        return root / 'quirewise-dist/build'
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
    # A symlink would make "../quirewise-conformance" resolve against the checkout,
    # outside the disposable workspace, so stage a writable copy instead.
    shutil.copytree(candidate, dest, copy_function=shutil.copyfile,
                    ignore=shutil.ignore_patterns('.git'))
    for directory, _, files in os.walk(dest):
        os.chmod(directory, 0o755)
        for filename in files:
            os.chmod(os.path.join(directory, filename), 0o644)
    return dest


def stage_fixtures(name, root, result):
    """Stage locked conformance samples beside Office and fail closed when they are absent."""
    if not needs_fixtures(name):
        return
    revision = LOCK.get('conformance')
    if 'conformance' not in PACKAGES or not re.fullmatch('[0-9a-f]{40}', revision or ''):
        raise ValueError('Unexpected public conformance revision')
    conformance = fixture_directory(root)
    if conformance.is_symlink():
        # The conformance caller stages its own checkout here; its samples are the caller's.
        revision = result.get('revision') or 'caller checkout'
    elif not conformance.exists():
        fetch(root, 'conformance')
    info = {'revision': revision, 'directory': str(conformance), 'files': {}, 'missing': []}
    result['fixtures'] = info
    for rel in FIXTURE_FILES:
        path = conformance / rel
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
    env['LSAN_OPTIONS'] += f':log_path={controls}/lsan'
    sp.run([binary, 'leak'], env=env, capture_output=True, timeout=30)
    leaks, errors = inspect_logs(controls)
    if errors or len(leaks) != 1 or leaks[0]['bytes'] != 73:
        raise RuntimeError('Failed to collect child-process leak report')


def inspect_logs(out):
    findings, errors = [], []
    for path in sorted(out.glob('lsan.*')):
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
    cases = list(ET.parse(junit).iter('testcase'))
    ran = [case for case in cases if case.find('skipped') is None and
           case.get('status') not in ('notrun', 'disabled')]
    if not ran:
        raise RuntimeError('No CTest cases executed')
    return [case.get('name') for case in ran]


def verdict(result, leaks, errors):
    """Missing inputs or invalid diagnostics make a run incomplete before anything else."""
    if 'error' in result or errors or result.get('fixture_errors'):
        return 'incomplete'
    if leaks:
        return 'leaks'
    if result.get('ctest_exit') or result.get('corpus_exit'):
        return 'tests failed'
    return 'passed'


def audit(name, candidate, out, scratch, result, cc):
    result['stage'] = 'detector self-test'
    probe(cc, scratch)
    result['control'] = 'clean and leaking processes verified'
    root = scratch / 'libraries'
    root.mkdir()
    stage_source(name, candidate, root)
    result['stage'] = 'dependencies'
    deps = sorted(dependencies(name))
    result['pins'] = {n: LOCK[n] for n in deps}
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda n: fetch(root, n), deps))
    result['stage'] = 'fixtures'
    stage_fixtures(name, root, result)
    build = scratch / 'build'
    src = source_directory(name, candidate, root)
    options = ['-DCMAKE_BUILD_TYPE=Debug', '-DBUILD_TESTING=ON', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
               f'-DCMAKE_C_COMPILER={cc}', f'-DCMAKE_C_FLAGS={FLAG} -g -O1 -fno-omit-frame-pointer',
               f'-DCMAKE_EXE_LINKER_FLAGS={FLAG} -no-pie', f'-DCMAKE_SHARED_LINKER_FLAGS={FLAG}']
    if name in INTEGRATION:
        options += [f'-DQUIREWISE_WORKSPACE={scratch}', '-DQUIREWISE_FLAVOR=full']
    else:
        options += source_options(root, deps)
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
    env = dict(os.environ, LSAN_OPTIONS=f'detect_leaks=1:exitcode=23:log_path={out}/lsan')
    junit = out / 'ctest.xml'
    test = sp.run(['ctest', '--test-dir', build, '--no-tests=error', '--output-on-failure',
                   '--timeout', '240', '--parallel', '2', '--output-junit', junit], env=env)
    result['ctest_exit'] = test.returncode
    result['tests'] = check_tests(junit)
    if name == 'pdf-sdk' or name in INTEGRATION:
        if 'quirewise_pdf_view_leak_test' not in result['tests']:
            raise RuntimeError('PDF open/close regression did not run')
    if needs_fixtures(name) and 'quirewise_office_extras' not in result['tests']:
        raise RuntimeError('Office extras regression did not run')
    if name in {'conformance', 'workspace'}:
        result['stage'] = 'corpus'
        runner = root / 'quirewise-conformance/runner.py'
        run = sp.run([sys.executable, runner, '--quirewise', build / 'quirewise-cli/quirewise',
                      '--schema-dir', root / 'quirewise-workspace/docs/plan/v0.4/schema',
                      '--exclude-format', 'pdg', '--exclude-format', 'pdz',
                      '--workdir', scratch / 'corpus-work', '--report', out / 'conformance.json'], env=env)
        result['corpus_exit'] = run.returncode
        if not (out / 'conformance.json').is_file():
            raise RuntimeError('Missing corpus report')
    result['stage'] = 'complete'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', choices=sorted(CALLERS), required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, default=Path('leak-results'))
    parser.add_argument('--cc', default='gcc')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {'package': args.package, 'revision': os.getenv('GITHUB_SHA'), 'tests': [], 'stage': 'init'}
    try:
        with tempfile.TemporaryDirectory(prefix='qw-leaks-') as temp:
            audit(args.package, args.candidate.resolve(strict=True), out, Path(temp), result, args.cc)
    except Exception as exc:
        result['error'] = str(exc)[:2000]
        print('Audit incomplete:', result['error'], file=sys.stderr)
    found, errors = inspect_logs(out)
    result.update(leaks=found, detector_errors=errors)
    status = verdict(result, found, errors)
    result['status'] = status
    (out / 'runtime.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    summary = (f"## Runtime leak audit — {status}\n\nStage `{result['stage']}` · "
               f"{len(result['tests'])} CTest cases · {len(found)} leak reports · "
               f"{len(errors)} detector errors\n\nSee `runtime.json`, `ctest.xml` and `lsan.*` in the caller artifact.\n")
    print(summary)
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            stream.write(summary)
    return int(status != 'passed')


if __name__ == '__main__':
    raise SystemExit(main())
