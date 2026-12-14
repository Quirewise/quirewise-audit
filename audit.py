"""Quirewise repository and workspace audit. Python 3.11+, Git, no plugins."""
import argparse
import html
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from engine import HERE, LIMIT, PACKAGES, compare, consumers, graph, snapshot


def workspace(root, ref, fetch=False):
    def read(name):
        path = root / ('quirewise-' + name)
        if fetch:
            subprocess.run(['git', 'clone', '--quiet', '--depth=1', '--no-checkout',
                            '--branch=main', 'https://github.com/Quirewise/' + path.name + '.git',
                            str(path)], check=True, timeout=300)
        if not (path / '.git').exists():
            raise ValueError(f'Missing checkout {path}')
        return name, snapshot(path, name, ref)
    with ThreadPoolExecutor(4) as pool:
        return dict(pool.map(read, sorted(PACKAGES)))


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def report(before, after, scope, out):
    result = compare(before, after)
    domains = {d for n in scope for d in after[n]['domains']}
    result['consumers'] = consumers(result['edges'], domains)
    result['revisions'] = {k: v['sha'] for k, v in after.items()}
    result['scope'] = sorted(scope)
    result['base'] = {n: before[n]['sha'] for n in scope}
    result['files'] = sum(after[n]['files'] for n in scope)
    result['large'] = {n + '/' + p: size for n in scope for p, size in after[n]['large'].items()}
    result['reduced'] = {n + '/' + p: [size[0], after[n]['large'].get(p, [None])[0]]
                         for n in scope for p, size in before[n]['large'].items()
                         if after[n]['large'].get(p, [0])[0] < size[0]}
    out.mkdir(parents=True, exist_ok=True)
    write(out / 'audit.json', result)
    state = 'FAIL' if result['failures'] else 'PASS'
    lines = [f'## Mechanical audit — {state}', '',
             f"{len(scope)} repositories scanned · {result['files']} sources · "
             f"{len(result['failures'])} regressions · {len(result['large'])} size warnings", '',
             'Affected downstream components — ' + (', '.join(result['consumers']) or 'none outside scope'), '',
             '### Regressions', *result['failures'], '', '### Resolved graph findings', *result['resolved'],
             '', '### Largest files (lines / bytes)', '']
    for path, (count, size) in sorted(result['large'].items(), key=lambda t: -t[1][0])[:20]:
        lines.append(f'{count} / {size}  {path}')
    summary = '\n\n'.join(html.escape(line.replace('\n', ' ').replace('\r', ' ')) for line in lines)
    (out / 'summary.md').write_text(summary + '\n', encoding='utf-8')
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            stream.write(summary[:100000] + '\n')
    print(lines[0], lines[2])
    for item in result['failures']:
        print('Regression', ascii(item))
    return int(bool(result['failures']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--repo', type=Path)
    mode.add_argument('--workspace', type=Path)
    parser.add_argument('--package', choices=sorted(PACKAGES))
    parser.add_argument('--base')
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--snapshot', type=Path, help='Write a candidate workspace baseline for human review')
    parser.add_argument('--out', type=Path, default=Path('reports'))
    args = parser.parse_args()
    if args.workspace:
        after = workspace(args.workspace, args.ref, args.fetch)
        if args.snapshot:
            write(args.snapshot, after)
            return 0
        scope = set(after)
    before = json.loads((HERE / 'baseline.json').read_text(encoding='utf-8'))
    if set(before) != PACKAGES:
        parser.error('Incomplete reference workspace')
    if args.repo:
        if not args.package or args.snapshot or args.fetch:
            parser.error('Use --repo with --package only for single-repository scans')
        name = args.package
        if args.base:
            before[name] = snapshot(args.repo, name, args.base)
        scope = {name}
        after = {**before, name: snapshot(args.repo, name, args.ref)}
    return report(before, after, scope, args.out)


if __name__ == '__main__':
    raise SystemExit(main())
