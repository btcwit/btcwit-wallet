#!/usr/bin/env python3
"""
BTCWit Wallet open-source hygiene, English UI, and security gate.
Run: python3 scripts/check_hygiene.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CJK_RE = re.compile(r'[\u4e00-\u9fff]')

PRIVATE_BRAND_PATTERNS = [
    (re.compile(r'handapp\.com', re.I), 'private domain handapp.com'),
    (re.compile(r'lanpang\.app', re.I), 'private domain lanpang.app'),
    (re.compile(r'\bLPBtcWallet\b'), 'legacy name LPBtcWallet'),
    (re.compile(r'\bLPWallet\b'), 'legacy name LPWallet'),
    (re.compile(r'\bLPWeb3\b'), 'legacy name LPWeb3'),
    (re.compile(r'蓝胖'), 'legacy Chinese brand'),
]

ENGLISH_ONLY_FILES = [
    'src/web/index.html',
    'src/web/shared/lp-common.js',
    'src/web/shared/qr-decoder.js',
    'src/core/WBVersion.h',
    'src/core/WBStrings.h',
    'src/platform/win/main.cpp',
    'src/platform/win/WBTorWin.cpp',
    'src/platform/win/res/BTCWitWallet.rc',
    'src/platform/mac/main.mm',
    'src/platform/mac/WBTorMac.mm',
    'src/platform/mac/Info.plist',
    'src/platform/mac/en.lproj/InfoPlist.strings',
    'src/platform/linux/main.cpp',
    'src/platform/linux/WBTorLinux.cpp',
    'src/platform/linux/btcwit-wallet.desktop',
    'installer/BTCWitWallet.iss',
    'installer/USER_AGREEMENT.txt',
    'README.md',
    'SECURITY.md',
    'THREAT_MODEL.md',
    'CONTRIBUTING.md',
]

# Dedicated i18n locale dictionary file: allowed to contain non-English translations
# (still checked for UTF-8, no BOM, and zero private brand leaks).
I18N_DICTIONARY_FILES = {
    'src/web/js/i18n-packs.js',
}

# Directories where all C/C++/ObjC++ string literals must be English-only (comments excluded)
USER_FACING_CPP_DIRS = [
    'src/core',
    'src/shell',
    'src/btc',
    'src/ui',
]

# Lexer regex matching C/C++ comments and double-quoted string literals without splitting on "https://"
CPP_TOKEN_RE = re.compile(
    r'(?P<line_comment>//[^\n]*)'
    r'|(?P<block_comment>/\*[\s\S]*?\*/)'
    r'|(?P<string>"(?:\\.|[^"\\])*")'
    r"|(?P<char>'(?:\\.|[^'\\])*')"
)

errors = []


def check_bom_and_brands(rel_path, check_brands=True):
    full = os.path.join(ROOT, rel_path)
    if not os.path.isfile(full):
        return
    with open(full, 'rb') as f:
        raw = f.read()
    if raw.startswith(b'\xef\xbb\xbf'):
        errors.append(f'[BOM] UTF-8 BOM found in {rel_path}')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        errors.append(f'[UTF8] Non-UTF-8 file: {rel_path}')
        return
    if not check_brands:
        return
    for rx, desc in PRIVATE_BRAND_PATTERNS:
        for i, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                errors.append(f'[BRAND] {rel_path}:{i}: {desc}: {line.strip()[:100]}')


def check_no_cjk_file(rel_path):
    full = os.path.join(ROOT, rel_path)
    if not os.path.isfile(full):
        errors.append(f'[MISSING] Required file missing: {rel_path}')
        return
    with open(full, 'r', encoding='utf-8') as f:
        for i, line in enumerate(f, 1):
            if CJK_RE.search(line):
                errors.append(f'[CJK] {rel_path}:{i}: {line.strip()[:100]}')


def strip_cpp_comments_keep_lines(text):
    """Replace comments with spaces while preserving line numbers and string literals intact."""
    def repl(m):
        if m.group('line_comment') or m.group('block_comment'):
            return '\n' * m.group(0).count('\n')
        return m.group(0)
    return CPP_TOKEN_RE.sub(repl, text)


def check_no_cjk_string_literals(rel_path):
    """Ensure C/C++ string literals outside comments contain no CJK (properly preserving URLs like https://)."""
    full = os.path.join(ROOT, rel_path)
    if not os.path.isfile(full):
        return
    with open(full, 'r', encoding='utf-8', errors='ignore') as f:
        text = f.read()
    for m in CPP_TOKEN_RE.finditer(text):
        s = m.group('string')
        if s and CJK_RE.search(s):
            line_no = text.count('\n', 0, m.start()) + 1
            errors.append(f'[CJK-STR] {rel_path}:{line_no}: {s[:100]}')


def check_security_rules():
    # 1. No .pdb packaged in installer
    iss = os.path.join(ROOT, 'installer/BTCWitWallet.iss')
    if os.path.isfile(iss):
        txt = open(iss, encoding='utf-8').read()
        if '.pdb' in txt.lower() and 'intentionally not packaged' not in txt.lower():
            errors.append('[SEC] installer/BTCWitWallet.iss must not package .pdb files')
        for i, line in enumerate(txt.splitlines(), 1):
            if line.strip().startswith('Source:') and '.pdb' in line.lower():
                errors.append(f'[SEC] installer/BTCWitWallet.iss:{i}: packages .pdb file')

    # 2. No unqualified LoadLibraryA/W in app/protocol layers
    ll_re = re.compile(r'\bLoadLibrary[AW]\s*\(')
    for app_sub in ('src/core', 'src/shell', 'src/platform', 'src/btc'):
        base_ll = os.path.join(ROOT, app_sub)
        if not os.path.isdir(base_ll):
            continue
        for dirpath, _, filenames in os.walk(base_ll):
            for fn in filenames:
                if not fn.endswith(('.h', '.hpp', '.c', '.cpp', '.mm')):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ROOT).replace('\\', '/')
                with open(full, encoding='utf-8', errors='ignore') as f:
                    stripped = strip_cpp_comments_keep_lines(f.read())
                for i, line in enumerate(stripped.splitlines(), 1):
                    if ll_re.search(line):
                        errors.append(f'[SEC] {rel}:{i}: use LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)')

    # 3. No inline event handlers in src/web/*.html
    web_dir = os.path.join(ROOT, 'src/web')
    if os.path.isdir(web_dir):
        inline_re = re.compile(r'<[a-zA-Z][^>]*\son(?:click|change|input|submit|keydown|keyup|mouseover)\s*=', re.I)
        for dirpath, _, filenames in os.walk(web_dir):
            for fn in filenames:
                if not fn.endswith('.html'):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ROOT).replace('\\', '/')
                with open(full, encoding='utf-8') as f:
                    for i, line in enumerate(f, 1):
                        if inline_re.search(line):
                            errors.append(f'[SEC] {rel}:{i}: inline HTML event handler forbidden')


def main():
    # Check BOM & brand across ALL of src/, tests/, installer/, cmake/, .github/, docs
    for top in ('src', 'tests', 'installer', 'cmake', '.github'):
        base = os.path.join(ROOT, top)
        if not os.path.isdir(base):
            continue
        for dirpath, _, filenames in os.walk(base):
            for fn in filenames:
                if fn.endswith(('.ico', '.icns', '.png')):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), ROOT).replace('\\', '/')
                check_bom_and_brands(rel, check_brands=True)
    for doc in ('README.md', 'SECURITY.md', 'THREAT_MODEL.md', 'CONTRIBUTING.md', 'CMakeLists.txt'):
        check_bom_and_brands(doc)

    # Check all web assets (HTML/CSS/JS) under src/web are English-only (except dedicated locale pack)
    web_dir = os.path.join(ROOT, 'src/web')
    if os.path.isdir(web_dir):
        for dirpath, _, filenames in os.walk(web_dir):
            for fn in filenames:
                if fn.endswith(('.html', '.css', '.js', '.mjs')):
                    rel = os.path.relpath(os.path.join(dirpath, fn), ROOT).replace('\\', '/')
                    if rel not in ENGLISH_ONLY_FILES and rel not in I18N_DICTIONARY_FILES:
                        check_no_cjk_file(rel)

    for rel in ENGLISH_ONLY_FILES:
        check_no_cjk_file(rel)

    for d in USER_FACING_CPP_DIRS:
        base = os.path.join(ROOT, d)
        if not os.path.isdir(base):
            continue
        for dirpath, _, filenames in os.walk(base):
            for fn in sorted(filenames):
                if fn.endswith(('.cpp', '.h', '.mm')):
                    rel = os.path.relpath(os.path.join(dirpath, fn), ROOT).replace('\\', '/')
                    check_no_cjk_string_literals(rel)

    check_security_rules()

    if errors:
        print(f'FAIL: {len(errors)} hygiene issue(s) found:')
        for e in errors[:60]:
            print('  ' + e)
        if len(errors) > 60:
            print(f'  ... and {len(errors) - 60} more')
        return 1
    print('OK: BTCWit Wallet open-source hygiene & English UI gate passed (0 violations).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
