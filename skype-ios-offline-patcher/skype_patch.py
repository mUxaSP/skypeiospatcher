#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
skype_patch.py - patcher for the old iOS client "Skype 3.5.454".

By mUxa (u/Motor-Statement-8615)

It turns the ORIGINAL App Store IPA into a build that boots into the main
menu WITHOUT any Skype server:

  * every hard-coded Skype server address  ->  a chosen IP
      - mode "offline": 127.0.0.1  (connection refused instantly, no network)
      - mode "lan":     your PC's LAN IP (use with server/fake_skype_server.py)
  * HTTP hosts ui.skype.com / secure.skype.com -> the same IP
  * login-failure handlers -> login-success handlers ("fail == success")
  * the anti-tamper alert is neutralised
  * a known crash in a block function is skipped (armv7)

WHAT WORKS AFTER PATCHING
  - the app starts and shows its main screen (tabs Contacts / Messages / Call / My Info).

WHAT DOES NOT WORK (and cannot, offline)
  - real Skype contacts, chats, incoming/outgoing messages, calls:
    all of that is delivered by the Skype network, which was shut down.
    The client does NOT keep chats locally, so there is nothing to fake.

This tool does NOT include Skype or any IPA. You must own a copy of the
original IPA and pass it with --input.

Usage
-----
  python skype_patch.py -i "Skype 3.5.454.ipa" -o "Skype 3.5.454-OFFLINE.ipa"
  python skype_patch.py -i in.ipa -o out.ipa --mode lan --ip 192.168.1.50

Requires Python 3.8+.
"""
import argparse
import os
import shutil
import struct
import sys
import tempfile
import zipfile

BIN_RELPATH = 'Payload/Skype.app/Skype'
VM_BASE = 0x10000000

# Hard-coded server lists inside the Mach-O (both armv6 and armv7 slices).
# Each tuple is (raw string in the binary, port).
SERVER_LISTS = [
    ('193.88.6.13:33033 194.165.188.79:33033 195.46.253.219:33033', 33033),
    ('193.88.6.19:33033 194.165.188.82:33033 195.46.253.211:33033 '
     '204.9.163.143:33033', 33033),
    ('194.165.188.89:33033 212.187.172.43:33033 195.46.253.200:33033 '
     '212.8.163.113:33033', 33033),
    ('193.95.154.38:12350 212.8.166.36:12350', 12350),
    ('195.215.8.140:23456 212.72.49.155:23456', 23456),
    ('194.165.188.85:12350', 12350),
    ('194.165.188.76:12350 212.8.163.76:12350', 12350),
    ('149.13.32.15:13392 212.161.8.36:13392 204.9.163.200:13392', 13392),
    ('204.9.163.214:12350', 12350),
]

# Paths used by the anti-tamper check. Replaced by equal-length decoys.
GUARD_PATHS = [
    ('/Library/MobileSubstrate', '/xibrary/MobileSubstrate'),
    ('/Applications/mAdvLock.app', '/Applications/xAdvLock.app'),
]

# (cpu-subtype, vm-address of a `bne` that jumps past the "software error" alert,
#  vm-address it must jump to)
ALERT_BRANCHES = [
    (6, 0x10047340, 0x10047388),   # armv6 SkypeAppDelegate
    (6, 0x10098B30, 0x10098B80),   # armv6 UniversalSkypeAppDelegate
    (9, 0x10047E0C, 0x10047E54),   # armv7 SkypeAppDelegate
    (9, 0x10098FCC, 0x1009901C),   # armv7 UniversalSkypeAppDelegate
]

# (failure selector, success selector) - a failure handler is redirected to its
# success twin inside the same class.
LOGIN_PAIRS = [
    ('skypeSessionLoginDidFailNotification:',
     'skypeSessionLoginDidFinishNotification:'),
    ('accountManagerLoginDidFailNotification:',
     'accountManagerLoginDidFinishNotification:'),
    ('_loginDidFailWithError:', '_loginDidFinish'),
]

# Known crash in a block function (armv7): a `bl objc_msgSend` that raises an
# exception -> `mov r0,#0` so the block returns nil and the exception is skipped.
# (cpu-subtype, vm-address, expected word, new word)
CRASH_SKIP = [(9, 0x101787F8, 0xEB1C2E3D, 0xE3A00000)]

HTTP_HOSTS = ('ui.skype.com', 'secure.skype.com')
BX_LR = 0xE12FFF1E


# --------------------------------------------------------------------------- mach-o
def parse_archs(data):
    """Return [(cpu_subtype, file_offset, size), ...] for a fat or thin Mach-O."""
    if data[:4] not in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        # thin binary: assume armv7
        return [(9, 0, len(data))]
    nfat = struct.unpack('>I', data[4:8])[0]
    out = []
    for i in range(nfat):
        _cpu, sub, off, sz, _al = struct.unpack('>5I', data[8 + 20 * i:8 + 20 * i + 20])
        out.append((sub, off, sz))
    return out


def parse_sections(sl):
    """Return {section_name: (vmaddr, size, fileoff)} for a 32-bit slice."""
    ncmd = struct.unpack('<I', sl[16:20])[0]
    p = 28
    secs = {}
    for _c in range(ncmd):
        if p + 8 > len(sl):
            break
        cmd, cs = struct.unpack('<II', sl[p:p + 8])
        if cs == 0 or p + cs > len(sl):
            break
        if cmd == 0x01:  # LC_SEGMENT
            nsec = struct.unpack('<I', sl[p + 48:p + 52])[0]
            q = p + 56
            for _s in range(nsec):
                sn, _gn = struct.unpack('<16s16s', sl[q:q + 32])
                addr, sz, fo = struct.unpack('<3I', sl[q + 32:q + 44])
                secs[sn.rstrip(b'\x00').decode('latin1')] = (addr, sz, fo)
                q += 68
        p += cs
    return secs


def find_method_blocks(sl):
    """Locate Objective-C method-list blocks: [(offset, {selector: imp}), ...]."""
    secs = parse_sections(sl)
    if '__objc_methname' not in secs or '__text' not in secs:
        return []
    mn = secs['__objc_methname']
    tx = secs['__text']
    mn_lo, mn_hi = mn[0], mn[0] + mn[1]
    tx_lo, tx_hi = tx[0], tx[0] + tx[1]
    n = len(sl) // 4
    vals = struct.unpack('<%dI' % n, sl[:n * 4])
    blocks = []
    i = 0
    while i < n - 2:
        if vals[i] == 12:  # entsize 12 => a method-list
            count = vals[i + 1]
            if 1 <= count <= 400 and i + 2 + 3 * count <= n:
                ok = True
                sels = {}
                for j in range(count):
                    e = i + 2 + 3 * j
                    svm, imp = vals[e], vals[e + 2]
                    if not (mn_lo <= svm < mn_hi and tx_lo <= (imp & ~1) < tx_hi):
                        ok = False
                        break
                    t = svm - VM_BASE
                    e0 = sl.find(b'\x00', t, t + 90)
                    name = sl[t:e0].decode('latin1') if e0 > t else ''
                    sels[name] = imp & ~1
                if ok and sels:
                    blocks.append((i * 4, sels))
                    i += 2 + 3 * count
                    continue
        i += 1
    return blocks


# --------------------------------------------------------------------------- string patching
def make_repl(old, port, ip):
    """Build a same-or-shorter replacement for a space-separated host:port list."""
    out = []
    total = 0
    while True:
        entry = '%s:%d' % (ip, port)
        need = len(entry) + (1 if out else 0)
        if total + need > len(old):
            break
        out.append(entry)
        total += need
    if not out:
        raise SystemExit('!! IP %r too long to fit %r:%d' % (ip, old, port))
    new = ' '.join(out)
    return new + '\x00' * (len(old) - len(new))


def patch_servers(data, ip):
    for old, port in SERVER_LISTS:
        old_b = old.encode()
        n = data.count(old_b)
        if n == 0:
            raise SystemExit('!! server list not found: %r\n'
                             '   Is this really the original Skype 3.5.454 IPA?'
                             % old)
        data = data.replace(old_b, make_repl(old, port, ip).encode())
        print('SRV   x%d  ...:%d -> %s' % (n, port, ip))
    return data


def patch_http_hosts(data, ip):
    ip_b = ip.encode()
    for host in HTTP_HOSTS:
        host_b = host.encode()
        pos = 0
        hits = []
        while True:
            i = data.find(host_b, pos)
            if i < 0:
                break
            pos = i + 1
            s0 = data.rfind(b'\x00', 0, i) + 1
            s1 = data.find(b'\x00', i)
            if s1 < 0:
                continue
            s = data[s0:s1]
            if not (s.startswith(b'http://') or s.startswith(b'https://')):
                continue
            new = s.replace(host_b, ip_b)
            if len(new) > len(s):
                raise SystemExit('!! IP %r is too long for HTTP host %r; '
                                 'use a shorter IP or --mode offline' % (ip, host))
            hits.append((s0, s1, s, new))
        if not hits:
            raise SystemExit('!! HTTP host not found: %r' % host)
        for s0, s1, _s, new in reversed(hits):
            data = data[:s0] + new + b'\x00' * (s1 - s0 - len(new)) + data[s1:]
        print('HTTP  %s: %d URL -> %s' % (host, len(hits), ip))
    return data


def patch_guard(data):
    for old, new in GUARD_PATHS:
        if len(old) != len(new):
            raise SystemExit('internal: guard length mismatch')
        old_b, new_b = old.encode(), new.encode()
        n = data.count(old_b)
        if n == 0:
            raise SystemExit('!! guard path not found: %r' % old)
        data = data.replace(old_b, new_b)
        print('GUARD x%d  %s -> %s' % (n, old, new))
    return data


# --------------------------------------------------------------------------- code patching
def patch_alert_branches(data):
    archs = {sub: (off, sz) for sub, off, sz in parse_archs(data)}
    for sub, vm, target in ALERT_BRANCHES:
        off, sz = archs[sub]
        fo = off + (vm - VM_BASE)
        if not (off <= fo < off + sz):
            raise SystemExit('!! alert branch %d:%08X outside slice' % (sub, vm))
        w = struct.unpack('<I', data[fo:fo + 4])[0]
        if (w & 0xFF000000) != 0x1A000000:
            raise SystemExit('!! %d:%08X is not bne (%08X)' % (sub, vm, w))
        tgt = vm + 8 + ((w & 0x00FFFFFF) << 2)
        if tgt != target:
            raise SystemExit('!! %d:%08X jumps to %08X, expected %08X'
                             % (sub, vm, tgt, target))
        data = data[:fo] + struct.pack('<I', (w & 0x00FFFFFF) | 0xEA000000) + data[fo + 4:]
        print('ALERT  sub=%d %08X: bne -> b' % (sub, vm))
    return data


def patch_login(data):
    """Redirect every login-failure method to its success twin (fail == success)."""
    patched = []
    for sub, off, sz in parse_archs(data):
        sl = data[off:off + sz]
        plan = {}
        for _b_off, sels in find_method_blocks(sl):
            for fail, fin in LOGIN_PAIRS:
                if fail in sels:
                    if fin in sels:
                        plan[sels[fail]] = ('REDIRECT', sels[fin])
                    else:
                        plan[sels[fail]] = ('NO-OP', None)
        for imp, (kind, tgt) in sorted(plan.items()):
            fo = off + (imp - VM_BASE)
            w0 = struct.unpack('<I', data[fo:fo + 4])[0]
            if (w0 & 0xFFFF0000) != 0xE92D0000:
                print('  !! sub=%d %08X: not a push prologue (%08X), skip'
                      % (sub, imp, w0))
                continue
            if kind == 'REDIRECT':
                delta = tgt - (imp + 8)
                if abs(delta) >= (1 << 25):
                    print('  !! sub=%d %08X: branch too far, skip' % (sub, imp))
                    continue
                word = 0xEA000000 | ((delta >> 2) & 0x00FFFFFF)
            else:
                word = BX_LR
            data = data[:fo] + struct.pack('<I', word) + data[fo + 4:]
            patched.append((sub, imp, kind, tgt))
            if kind == 'REDIRECT':
                print('LOGIN sub=%d %08X -> %08X (fail = success)' % (sub, imp, tgt))
            else:
                print('LOGIN sub=%d %08X -> no-op (no twin)' % (sub, imp))
    if len(patched) < 8:
        raise SystemExit('!! too few login patches (%d) - wrong binary?' % len(patched))
    return data, patched


def patch_crash_skip(data):
    archs = {sub: (off, sz) for sub, off, sz in parse_archs(data)}
    for sub, vm, expect, new in CRASH_SKIP:
        if sub not in archs:
            print('CRASH  sub=%d absent, skip' % sub)
            continue
        off, sz = archs[sub]
        fo = off + (vm - VM_BASE)
        if not (off <= fo < off + sz):
            raise SystemExit('!! crash-skip %d:%08X outside slice' % (sub, vm))
        w = struct.unpack('<I', data[fo:fo + 4])[0]
        if w != expect:
            raise SystemExit('!! crash-skip %d:%08X word %08X != %08X'
                             % (sub, vm, w, expect))
        data = data[:fo] + struct.pack('<I', new) + data[fo + 4:]
        print('CRASH  sub=%d %08X: %08X -> %08X' % (sub, vm, expect, new))
    return data


# --------------------------------------------------------------------------- IPA build
ITUNES_METADATA = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>appleId</key><string>skype.user@icloud.com</string>
    <key>artistId</key><integer>290214422</integer>
    <key>artistName</key><string>Skype Communications S.a.r.l.</string>
    <key>bundleDisplayName</key><string>Skype</string>
    <key>bundleIdentifier</key><string>com.skype.skype</string>
    <key>bundleShortVersionString</key><string>3.5.454</string>
    <key>bundleVersion</key><string>3.5.0.454</string>
    <key>itemName</key><string>Skype</string>
    <key>purchaseDate</key><date>2011-01-01T00:00:00Z</date>
    <key>softwareVersionBundleId</key><string>com.skype.skype</string>
    <key>softwareVersionExternalIdentifier</key><integer>454</integer>
</dict>
</plist>
'''


def build_ipa(ipa_in, ipa_out, ip):
    if not os.path.exists(ipa_in):
        raise SystemExit('input IPA not found: %s' % ipa_in)
    if os.path.abspath(ipa_in) == os.path.abspath(ipa_out):
        raise SystemExit('input and output must be different files')

    tmp = tempfile.mkdtemp(prefix='skype35_')
    try:
        print('Extracting %s ...' % os.path.basename(ipa_in))
        with zipfile.ZipFile(ipa_in) as z:
            z.extractall(tmp)
        binpath = os.path.join(tmp, BIN_RELPATH.replace('/', os.sep))
        if not os.path.exists(binpath):
            raise SystemExit('this IPA has no %s' % BIN_RELPATH)
        data = open(binpath, 'rb').read()
        print('Binary: %d bytes' % len(data))

        data = patch_servers(data, ip)
        data = patch_http_hosts(data, ip)
        data = patch_guard(data)
        data = patch_alert_branches(data)
        data, patched = patch_login(data)
        data = patch_crash_skip(data)

        open(binpath, 'wb').write(data)

        app_dir = os.path.join(tmp, 'Payload', 'Skype.app')
        with open(os.path.join(app_dir, 'iTunesMetadata.plist'), 'w', encoding='utf-8') as f:
            f.write(ITUNES_METADATA)

        if os.path.exists(ipa_out):
            os.remove(ipa_out)
        print('Building %s ...' % os.path.basename(ipa_out))
        with zipfile.ZipFile(ipa_out, 'w', zipfile.ZIP_DEFLATED) as z:
            for root, _dirs, files in os.walk(os.path.join(tmp, 'Payload')):
                for fn in files:
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, tmp).replace('\\', '/')
                    z.write(full, rel)

        verify(ipa_out, ip, patched)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verify(ipa_out, ip, patched):
    with zipfile.ZipFile(ipa_out) as z:
        check = z.read(BIN_RELPATH)
    archs = {sub: off for sub, off, _sz in parse_archs(check)}

    ok_srv = all(make_repl(old, port, ip).encode() in check for old, port in SERVER_LISTS)
    ok_guard = all(new.encode() in check for _old, new in GUARD_PATHS) and \
               all(old.encode() not in check for old, _new in GUARD_PATHS)
    ok_http = all(h.encode() not in check for h in HTTP_HOSTS)

    ok_alert = True
    for sub, vm, _target in ALERT_BRANCHES:
        w = struct.unpack('<I', check[archs[sub] + (vm - VM_BASE):
                                      archs[sub] + (vm - VM_BASE) + 4])[0]
        if (w & 0xFF000000) != 0xEA000000:
            ok_alert = False

    ok_crash = True
    for sub, vm, _expect, new in CRASH_SKIP:
        if sub not in archs:
            continue
        w = struct.unpack('<I', check[archs[sub] + (vm - VM_BASE):
                                      archs[sub] + (vm - VM_BASE) + 4])[0]
        if w != new:
            ok_crash = False

    ok_login = True
    for sub, imp, kind, tgt in patched:
        w = struct.unpack('<I', check[archs[sub] + (imp - VM_BASE):
                                      archs[sub] + (imp - VM_BASE) + 4])[0]
        if kind == 'REDIRECT':
            delta = tgt - (imp + 8)
            if w != (0xEA000000 | ((delta >> 2) & 0x00FFFFFF)):
                ok_login = False
        elif w != BX_LR:
            ok_login = False

    print('')
    print('Check servers:     %s' % ('OK' if ok_srv else 'FAILED'))
    print('Check guard:       %s' % ('OK' if ok_guard else 'FAILED'))
    print('Check HTTP hosts:  %s' % ('OK' if ok_http else 'FAILED'))
    print('Check alert:       %s' % ('OK' if ok_alert else 'FAILED'))
    print('Check crash-skip:  %s' % ('OK' if ok_crash else 'FAILED'))
    print('Check login:       %s (%d points)' %
          ('OK, fail = success' if ok_login else 'FAILED', len(patched)))
    if not all((ok_srv, ok_guard, ok_http, ok_alert, ok_crash, ok_login)):
        raise SystemExit('verification failed')
    print('')
    print('Done: %s' % ipa_out)


def interactive():
    """Friendly mode for double-click / drag & drop: asks for paths, never
    closes the window abruptly."""
    print('=== Skype 3.5.454 offline patcher ===')
    print('By mUxa (u/Motor-Statement-8615)')
    print('Drag the "Skype 3.5.454.ipa" file here, or paste its path.')
    print('')
    try:
        raw = input('IPA: ').strip().strip('"').strip("'")
    except EOFError:
        return 1
    if not raw:
        print('No path given.')
        _pause()
        return 1

    ipa_in = raw
    default_out = os.path.splitext(ipa_in)[0] + '-OFFLINE.ipa'
    print('Mode: offline (127.0.0.1) - no network or PC needed.')
    try:
        ans = input('Save as [%s]: ' % default_out).strip().strip('"').strip("'")
    except EOFError:
        ans = ''
    out = ans or default_out

    try:
        print('')
        build_ipa(ipa_in, out, '127.0.0.1')
    except SystemExit as e:
        print('')
        print('ERROR: %s' % e)
    except Exception as e:  # noqa: BLE001 - show any error instead of closing
        print('')
        print('ERROR: %s: %s' % (type(e).__name__, e))
    _pause()
    return 0


def _pause():
    try:
        input('\nPress Enter to close this window...')
    except EOFError:
        pass


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    # Double-click / no arguments in a real console -> interactive mode.
    if not argv and sys.stdin is not None and sys.stdin.isatty():
        return interactive()

    ap = argparse.ArgumentParser(
        description='Patch the old iOS Skype 3.5.454 IPA to boot into the '
                    'main menu offline.',
        epilog='By mUxa (u/Motor-Statement-8615). '
               'Not affiliated with Microsoft or Skype.')
    ap.add_argument('-i', '--input', required=True,
                    help='path to the ORIGINAL "Skype 3.5.454.ipa"')
    ap.add_argument('-o', '--output',
                    help='output IPA (default: <input>-OFFLINE.ipa)')
    ap.add_argument('--mode', choices=('offline', 'lan'), default='offline',
                    help='offline = 127.0.0.1 (no network needed); '
                         'lan = your PC IP (use with the fake server)')
    ap.add_argument('--ip', default=None,
                    help='IP used in lan mode (required when --mode lan)')
    args = ap.parse_args(argv)

    if args.mode == 'offline':
        ip = '127.0.0.1'
    else:
        if not args.ip:
            ap.error('--ip is required in lan mode')
        ip = args.ip

    out = args.output or (os.path.splitext(args.input)[0] + '-OFFLINE.ipa')
    print('Mode: %s   IP: %s' % (args.mode, ip))
    build_ipa(args.input, out, ip)
    return 0


if __name__ == '__main__':
    sys.exit(main())
