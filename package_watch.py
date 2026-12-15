"""Follow signed Windows app registrations, never a filename or an arbitrary folder scan."""
import ctypes as c
from pathlib import Path
import re
import time

import automatic
import routing_rules as rr

# Main packages only. Resource packs and bundles do not identify a launchable app.
FULL = re.compile(r"([a-z0-9.-]+)_(\d+\.\d+\.\d+\.\d+)_(x86|x64|arm|arm64|neutral)__([a-z0-9]{13})", re.I)


def identity(path):
    path = Path(path)
    for folder in path.parents:
        if folder.parent.name.lower() != 'windowsapps':
            continue
        match = FULL.fullmatch(folder.name)
        if not match or path.suffix.lower() != '.exe':
            return None
        rel = path.relative_to(folder)
        if '..' in rel.parts or ':' in str(rel):
            return None
        return match[1] + '_' + match[4], rel
    return None


def registered(family):
    """Only packages registered for this Windows user. No PowerShell or registry crawl."""
    kernel = c.WinDLL("kernel32")
    names = kernel.GetPackagesByPackageFamily
    names.argtypes = [c.c_wchar_p, c.POINTER(c.c_uint), c.POINTER(c.c_wchar_p),
                      c.POINTER(c.c_uint), c.c_wchar_p]
    root = kernel.GetPackagePathByFullName
    root.argtypes = [c.c_wchar_p, c.POINTER(c.c_uint), c.c_wchar_p]
    count, size = c.c_uint(), c.c_uint()
    status = names(family, c.byref(count), None, c.byref(size), None)
    if status == 0 and not count.value:
        return []
    if status != 122 or not 0 < count.value <= 256 or not 0 < size.value <= 65536:
        raise OSError("Package registration unavailable")
    buf = c.create_unicode_buffer(size.value)
    items = (c.c_wchar_p * count.value)()
    if names(family, c.byref(count), items, c.byref(size), buf):
        raise OSError("Package registration changed")
    result = []
    for name in items[:count.value]:
        match = FULL.fullmatch(name)
        if not match or (match[1] + '_' + match[4]).lower() != family.lower():
            continue
        length = c.c_uint(32768)
        path = c.create_unicode_buffer(length.value)
        if root(name, c.byref(length), path):
            raise OSError("Package location unavailable")
        base = Path(path.value)
        if base.name.lower() == name.lower() and base.parent.name.lower() == 'windowsapps':
            result.append(base)
    return result


def candidate(target):
    """A unique registered main package and the very same executable in its manifest."""
    import xml.etree.ElementTree as ET
    key = identity(target)
    if not key:
        return None
    family, rel = key
    roots = registered(family)
    if len(roots) != 1:
        return None
    root = roots[0]
    real = root.resolve(strict=True)
    exe = (root / rel).resolve(strict=True)
    if (real.name.lower() != root.name.lower() or real.parent.name.lower() != 'windowsapps'
            or exe != real / rel or not exe.is_file()):
        return None
    try:
        manifest = ET.parse(root / 'AppxManifest.xml')
    except ET.ParseError:
        return None
    for app in manifest.findall('./{*}Applications/{*}Application'):
        if Path(app.get('Executable', '')) == rel:
            return exe
    return None


def plan(rows):
    targets = {Path(r['target']) for r in rows if r['kind'] == 'app'}
    changes, pending = {}, set()
    for row in rows:
        if row['kind'] != 'app' or not identity(row['target']):
            continue
        old = Path(row['target'])
        try:
            new = candidate(old)
            if new and old.is_file() and new == old.resolve(strict=True):
                continue
        except (OSError, ValueError, RuntimeError):
            new = None
        if not new or new in targets:
            pending.add(row['id'])
        else:
            changes.setdefault(new, []).append(row['id'])
    moves = {}
    for new, ids in changes.items():
        if len(ids) != 1:
            pending.update(ids)
        else:
            moves[ids[0]] = str(new)
    return moves, pending


def check():
    """Atomic rule migration. The helper is never run with an incomplete replacement list."""
    import firewall
    import strict_gate
    if not rr.FILE.is_file():
        return True
    import json
    stamp = rr.FILE.read_bytes()
    rows = json.loads(stamp.decode("utf-8-sig"))
    moves, unresolved = plan(rows)
    marker = rr.FILE.with_name('package-sync.pending')
    if not moves and not marker.exists():
        return not unresolved
    if moves:
        if len({r['id'] for r in rows}) != len(rows):
            return False
        for row in rows:
            if row['id'] in moves:
                row['target'] = moves[row['id']]
        with rr.write_guard():
            if rr.FILE.read_bytes() != stamp:
                return False
            backup = rr.FILE.with_name('routing-rules.before-package-update.bak')
            automatic.write_json(backup, automatic.read_json(rr.FILE))
            if strict_gate.enabled():
                marker.touch()
            automatic.write_json(rr.FILE, rows)
        import diagnostics
        diagnostics.log('rules', f'Windows app paths updated: {len(moves)}')
    if marker.exists():
        if strict_gate.enabled():
            if unresolved or missing(rr.load()):
                return False
            if not firewall.in_sync():
                firewall.sync(allow_prompt=False)
            if not firewall.in_sync():
                return False
        marker.unlink(missing_ok=True)
    return not unresolved


def missing(rules):
    return [r.id for r in rules if r.kind == 'app' and r.route != 'direct' and not Path(r.target).is_file()]


def watch():
    """Fallback for VPN clients using the Python background."""
    import diagnostics
    while True:
        try:
            check()
        except Exception as error:
            diagnostics.log('rules', 'Windows app watch: ' + type(error).__name__)
        time.sleep(15)
