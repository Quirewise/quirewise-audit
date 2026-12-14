"""Read tracked Git blobs only. Never import, configure or run a caller checkout."""
import json
import posixpath
import re
import subprocess
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
POLICY = json.loads((HERE / 'policy.json').read_text(encoding='utf-8'))
LIMIT = POLICY['limits']
COMPONENTS = POLICY['components']
PACKAGES = set(POLICY['allowed']) - {c for v in COMPONENTS.values() for c in v.values()}
CALLERS = PACKAGES | set(POLICY['caller_only'])
C_SUFFIX = {'.c', '.h', '.inc', '.inl', '.cpp', '.hpp', '.cc', '.cxx'}
SOURCE = C_SUFFIX | {'.py', '.ps1', '.sh', '.cmake', '.rs', '.js', '.ts'}
COMMENT = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/''', re.S)
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"\n]+)[>"]', re.M)
LINK = re.compile(r'\btarget_link_libraries\s*\(\s*([^\s)]+)([^)]*)\)', re.I)


def git(root, *args, data=None):
    return subprocess.run(['git', '-C', str(root), *args], input=data,
                          stdout=subprocess.PIPE, check=True).stdout


def sources(root, ref):
    """Batch read by object ID. Do not follow symlinks or apply checkout filters."""
    rows = []
    for record in git(root, 'ls-tree', '-rz', ref).split(b'\0'):
        if not record:
            continue
        meta, raw = record.split(b'\t', 1)
        mode, _, oid = meta.split()
        path = PurePosixPath(raw.decode('utf-8'))
        if path.suffix.lower() not in SOURCE and path.name != 'CMakeLists.txt':
            continue
        if mode not in (b'100644', b'100755'):
            raise ValueError(f'Unsupported source mode {mode!r} for {path}')
        rows.append((str(path), oid))
    if not rows:
        raise ValueError(f'No sources in {root} at {ref}')
    data = git(root, 'cat-file', '--batch', data=b''.join(oid+b'\n' for _, oid in rows))
    offset = 0
    for path, oid in rows:
        end = data.index(b'\n', offset)
        actual, kind, size = data[offset:end].split()
        if actual != oid or kind != b'blob':
            raise ValueError(f'Missing source {path}')
        offset = end + 1 + int(size)
        yield path, data[end+1:offset].replace(b'\r\n', b'\n')
        offset += 1


def alias(name):
    name = name.lower().removeprefix('quirewise_')
    return POLICY['aliases'].get(name, name)


def links(text, domain):
    # Union of literal declarations across build variants. Ignore auxiliary tests.
    clean = re.sub(r'#\[\[.*?\]\]', '', text, flags=re.S)
    clean = re.sub(r'#[^\n]*', '', clean)
    if domain == 'dist' and re.search(r'target_link_libraries\(quirewise_capi\s+PRIVATE\s+\$\{QW_CAPI_LIBS\}', clean):
        for entry in re.findall(r'(?:set|list)\(\s*(?:APPEND\s+)?QW_CAPI_LIBS\s+([^)]*)\)', clean):
            for name in re.findall(r'Quirewise::(\w+)', entry):
                yield alias(name)
    for target, args in LINK.findall(clean):
        if target not in {'quirewise_' + domain, 'quirewise' if domain == 'cli' else '',
                          'quirewise_office_extras_impl' if domain == 'office' else ''}:
            continue
        for name in re.findall(r'\b(?:Quirewise::|quirewise_)(\w+)', args):
            yield alias(name)


def scan(package, files):
    if package not in CALLERS:
        raise ValueError('Unregistered package ' + package)
    result = dict(files=0, large={}, exports=[], domains={}, issues={}, imports=[])
    for path, raw in files:
        p = PurePosixPath(path)
        domain = COMPONENTS.get(package, {}).get(p.parts[0], package)
        node = result['domains'].setdefault(domain, {'links': set(), 'uses': set()})
        result['files'] += 1
        lines = raw.count(b'\n') + int(bool(raw) and not raw.endswith(b'\n'))
        if lines > LIMIT['warn_lines'] or len(raw) > LIMIT['bytes']:
            result['large'][path] = [lines, len(raw)]
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            result['issues']['UTF8 ' + path] = 1
            continue
        if p.name == 'CMakeLists.txt' or p.suffix == '.cmake':
            node['links'].update(links(text, domain))
            continue
        if p.suffix.lower() not in C_SUFFIX:
            continue
        if 'include/quirewise/' in path:
            result['exports'].append('quirewise/' + path.split('include/quirewise/', 1)[1])
        if set(p.parts[:-1]) & {'tests', 'test', 'examples', 'tools', 'fuzz', 'fixtures'}:
            continue
        # Preserve physical lines in diagnostics, including continued directives.
        text = COMMENT.sub(lambda m: ' ' + '\n' * m[0].count('\n')
                           if m[0].startswith('/') else m[0], text)
        logical = ''
        for number, line in enumerate(text.split('\n'), 1):
            if not logical:
                start = number
            if line.endswith('\\'):
                logical += line[:-1]
                continue
            match = INCLUDE.match(logical + line)
            logical = ''
            if not match:
                continue
            inc = match[1]
            inc = posixpath.normpath(inc.replace('\\', '/'))
            dest = posixpath.normpath(posixpath.join(str(p.parent), inc))
            if dest.startswith('../') or dest.startswith('/') or (package in COMPONENTS and
                    dest.split('/')[0] in COMPONENTS[package] and dest.split('/')[0] != p.parts[0]):
                result['issues'][f'ESCAPE {path} -> {inc}'] = 1
            if inc.endswith(('.c', '.cpp', '.cc')):
                result['issues'][f'INLINE-C {path} -> {inc}'] = 1
            if not inc.startswith('quirewise/') or inc.count('/') < 2:
                continue
            owner = alias(inc.split('/')[1])
            if owner == domain:
                continue
            node['uses'].add(inc)
            result['imports'].append({'domain': domain, 'owner': owner, 'header': inc,
                                      'path': path, 'line': start})
            if '/internal/' in inc or '/private/' in inc or '/src/' in inc:
                key = f'PRIVATE {domain} -> {inc}'
                result['issues'][key] = result['issues'].get(key, 0) + 1
        if domain != 'types':
            for symbol in re.findall(r'\b(?:struct|enum)\s+(Qw(?:Status|Error|RuntimeBuffer|PageDocument|PageImage|FormatId))\s*\{', text):
                result['issues'][f'TYPE {path} {symbol}'] = 1
    for node in result['domains'].values():
        for key in node:
            node[key] = sorted(node[key])
    result['exports'].sort()
    return result


def snapshot(root, package, revision='HEAD'):
    sha = git(root, 'rev-parse', '--verify', '--end-of-options', revision+'^{commit}').decode().strip()
    return dict(sha=sha, **scan(package, sources(root, sha)))


def graph(state):
    owners = {domain: pkg for pkg, repo in state.items() for domain in repo['domains']}
    edges, issues = {}, {}
    for pkg, repo in state.items():
        for issue, count in repo['issues'].items():
            issues[f'{pkg} {issue}'] = count
        for domain, node in repo['domains'].items():
            deps = set(node['links'])
            for header in node['uses']:
                owner = alias(header.split('/')[1])
                deps.add(owner)
                if owner not in node['links']:
                    issues[f'UNDECLARED {domain} -> {owner}'] = 1
                if (owner in owners or owner not in POLICY['external']) and (owner not in owners or
                        header not in state[owners[owner]]['exports']):
                    issues[f'MISSING {domain} -> {header}'] = 1
            for dep in deps:
                if dep not in POLICY['allowed'].get(domain, POLICY['caller_only'].get(domain, [])):
                    issues[f'BOUNDARY {domain} -> {dep}'] = 1
            edges[domain] = sorted(deps)
    done = set()

    def visit(item, path):
        if item in path:
            issues['CYCLE ' + ' -> '.join(path[path.index(item):] + [item])] = 1
        elif item not in done:
            for dep in edges.get(item, []):
                visit(dep, path+[item])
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


def compare(before, after):
    _, old = graph(before)
    edges, now = graph(after)
    failures = [f'{key} ({old.get(key, 0)} -> {n})' for key, n in now.items() if n > old.get(key, 0)]
    for pkg, repo in after.items():
        previous = before[pkg]['large']
        for path, values in repo['large'].items():
            for i, unit in enumerate(('lines', 'bytes')):
                cap = max(LIMIT[unit], previous.get(path, [0, 0])[i])
                if values[i] > cap:
                    failures.append(f'SIZE {pkg}/{path} {values[i]} {unit} > {cap}')
    return dict(failures=sorted(failures), debt=now, edges=edges,
                resolved=sorted(k for k in old if now.get(k, 0) < old[k]))
