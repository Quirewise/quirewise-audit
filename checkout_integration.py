"""Recreate an explicitly reviewed set of public revisions for integration tests."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess

from engine import HERE, PACKAGES


def checkout(item):
    name, sha = item
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError(name)
    root = Path('integration') / ('quirewise-' + name)
    root.mkdir(parents=True, exist_ok=False)

    def git(*args):
        subprocess.run(['git', *args], cwd=root, check=True, timeout=300)

    git('init', '-q')
    git('fetch', '--quiet', '--depth=1', '--no-tags',
        'https://github.com/Quirewise/' + root.name + '.git', sha)
    git('checkout', '--quiet', '--detach', sha)


if __name__ == '__main__':
    versions = json.loads((HERE / 'integration.json').read_text(encoding='utf-8'))
    if set(versions) != PACKAGES:
        raise ValueError('Incomplete public integration set')
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(checkout, versions.items()))
