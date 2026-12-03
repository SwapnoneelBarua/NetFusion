"""Acquire the pinned, separately executed Windows TUN runtime."""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request
import uuid
import zipfile


ASSETS = {
    'sing-box-1.12.12-windows-amd64.zip': {
        'url': 'https://github.com/SagerNet/sing-box/releases/download/v1.12.12/sing-box-1.12.12-windows-amd64.zip',
        'sha256': '352c69526b76cd199539c0e02b4042d1acc109cde3a0a671a40af4e24290faa4',
    },
    'wintun-0.14.1.zip': {
        'url': 'https://www.wintun.net/builds/wintun-0.14.1.zip',
        'sha256': '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
    },
    'sing-box-v1.12.12.tar.gz': {
        'url': 'https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v1.12.12',
        'sha256': 'f08add81eab7e4d6091195179bb39fa3f64dbb0326feaa022994566b702d1245',
    },
    'gpl-3.0.txt': {
        'url': 'https://www.gnu.org/licenses/gpl-3.0.txt',
        'sha256': '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
    },
}
RUNTIME_BINARY_SHA256 = {
    'sing-box.exe': 'f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747',
    'wintun.dll': 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
}
RUNTIME_FIXED_FILES = frozenset({
    'sing-box.exe', 'wintun.dll', 'licenses/GPL-3.0.txt',
    'licenses/sing-box-LICENSE.txt', 'licenses/wintun-LICENSE.txt',
    'licenses/wintun-README.md', 'THIRD_PARTY_NOTICES.md',
    'SOURCE_COMPLIANCE.md', 'sources/sing-box-v1.12.12.tar.gz',
})
WINTUN_SIGNER_THUMBPRINT = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'

NOTICE = '''# NetFusion TUN runtime notices

NetFusion executes the unmodified sing-box Windows amd64 1.12.12 release as a
separate process. No sing-box GPL or HypoMux AGPL source is copied into NetFusion's
Python modules. This separation does not itself determine the license of any
combined distribution; publishers must review their distribution obligations.

- sing-box: Copyright (C) 2022 nekohasekai, GPL-3.0-or-later, with the additional
  upstream naming notice. Keep licenses/sing-box-LICENSE.txt and
  licenses/GPL-3.0.txt with every redistributed executable.
- Wintun 0.14.1 prebuilt AMD64 DLL: WireGuard LLC's Prebuilt Binaries License,
  NOT a claim that this prebuilt DLL is GPL. Keep licenses/wintun-LICENSE.txt.
  Redistribution is permitted alongside software using only its permitted API;
  do not modify the DLL or imply upstream endorsement. sing-box's Go Wintun
  wrapper accesses the permitted Wintun API.

The SHA-256 pins and original download URLs are in manifest.json. The Wintun
signature must validate as WireGuard LLC on Windows during acquisition. Hashes
provide reproducibility, not application signing: NetFusion itself is not
signed by this acquisition tool. Wintun is not loaded and no driver, adapter,
route, DNS setting, or elevation is installed/requested by this tool.

See SOURCE_COMPLIANCE.md before publishing binaries.
'''
SOURCE_COMPLIANCE = '''# Corresponding source and release obligations

The unmodified sing-box v1.12.12 source archive is supplied at
sources/sing-box-v1.12.12.tar.gz, including go.mod, go.sum and upstream build
scripts. Official binary revision: 54ed58499d7063136ed52dabf87d179d252425d0.
Compiler: Go 1.25.3; platform: windows/amd64; CGO disabled. Build tags:
with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale.

GPL-3.0-or-later applies to sing-box and any covered modifications. For a network
binary release, supply all corresponding source (including required non-system
Go dependency source and build scripts) from the same download location, with
clear directions alongside the executable, under GPLv3 section 6(d). A link only
to somebody else's upstream Git repository is not a distributor's written
source offer. If instead using section 6(b), the actual distributor must make
and honor the valid written offer for at least three years and as long as the
relevant support/spares are offered; this file does NOT make that offer.

Do not remove source archives or license texts from the published source
companion. Keep each Go dependency's own license/notice within its source.
Before release, verify that complete sources are actually downloadable, include
any changed sources, and review GPL/Wintun obligations for the chosen bundle.
No AGPL HypoMux source has been included in NetFusion implementation modules.

Authoritative upstream sources and license text:
https://github.com/SagerNet/sing-box/tree/v1.12.12
https://www.gnu.org/licenses/gpl-3.0.html#section6
https://www.wintun.net/builds/wintun-0.14.1.zip (LICENSE.txt inside archive)
'''


def verify_sha256(path: str | Path, expected: str) -> Path:
    """Reject corrupt/untrusted input before it can be unpacked or executed."""
    if not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('Expected SHA-256 must be exactly 64 lowercase hexadecimal characters')
    path = Path(path)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != expected:
        raise ValueError(f'SHA-256 mismatch for {path.name}: expected {expected}, got {digest}')
    return path


def go_dependencies(executable: str | Path) -> list[tuple[str, str, str]]:
    """Read the linked module/source pins from the verified official Go binary."""
    path = verify_sha256(executable, 'f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747')
    data = path.read_bytes()
    offset = data.find(b'\xff Go buildinf:')
    if offset < 0 or data[offset + 15] & 2 == 0:
        raise ValueError('Unsupported Go build information in pinned runtime')
    cursor = offset + 32

    def string_at_cursor() -> bytes:
        nonlocal cursor
        size, shift = 0, 0
        for _ in range(10):
            value = data[cursor]
            cursor += 1
            size |= (value & 127) << shift
            if value < 128:
                break
            shift += 7
        else:
            raise ValueError('Malformed Go build information')
        value = data[cursor:cursor + size]
        if len(value) != size:
            raise ValueError('Truncated Go build information')
        cursor += size
        return value

    version = string_at_cursor().decode('utf-8')
    if version != 'go1.25.3':
        raise ValueError(f'Unexpected Go toolchain: {version}')
    module_info = string_at_cursor()[16:-16].decode('utf-8')
    return [tuple(line.split('\t')[1:4]) for line in module_info.splitlines()
            if line.startswith('dep\t')]


def verify_go_zip(path: str | Path, expected_h1: str) -> Path:
    """Verify Go's canonical directory hash, not a proxy-supplied checksum."""
    path = Path(path)
    if not re.fullmatch(r'h1:[A-Za-z0-9+/]{43}=', expected_h1):
        raise ValueError('Invalid Go source h1 pin')
    outer = hashlib.sha256()
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError(f'Duplicate files in Go source archive: {path.name}')
        for name in sorted(names):
            with archive.open(name) as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            outer.update(f'{digest}  {name}\n'.encode('utf-8'))
    actual = 'h1:' + base64.b64encode(outer.digest()).decode('ascii')
    if actual != expected_h1:
        raise ValueError(f'Go source h1 mismatch for {path.name}: expected {expected_h1}, got {actual}')
    return path


def dependency_source_file(module: str, version: str) -> str:
    """Derive the only permitted source path from a linked Go module."""
    if (not isinstance(module, str) or not module or '\\' in module or ':' in module
            or any(part in ('', '.', '..') for part in module.split('/'))
            or not isinstance(version, str) or not re.fullmatch(r'v[0-9][A-Za-z0-9.+-]*', version)):
        raise ValueError('Invalid runtime source dependency identity')
    escaped = ''.join('!' + char.lower() if char.isupper() else char for char in module)
    return f'sources/modules/{escaped}/@v/{version}.zip'


def verify_linked_sources(directory: Path, manifest: dict, *, inventory_backend=None) -> set[str]:
    """Require the exact binary-linked identities and canonical Go source hashes."""
    linked = (inventory_backend or go_dependencies)(directory / 'sing-box.exe')
    dependencies = manifest.get('source_dependencies')
    if not linked or not isinstance(dependencies, list):
        raise ValueError('Runtime manifest is missing binary-linked dependency sources')
    declared = []
    files = set()
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise ValueError('Invalid runtime dependency source record')
        identity = tuple(dependency.get(key) for key in ('module', 'version', 'go_h1'))
        if not all(isinstance(item, str) for item in identity):
            raise ValueError('Invalid runtime dependency source identity')
        name = dependency_source_file(*identity[:2])
        if dependency.get('file') != name or name in files:
            raise ValueError('Invalid or duplicate runtime dependency source path')
        declared.append(identity)
        files.add(name)
    if sorted(declared) != sorted(linked) or len({item[0] for item in declared}) != len(declared):
        raise ValueError('Runtime manifest dependency sources differ from the binary-linked inventory')
    for dependency in dependencies:
        verify_go_zip(directory / dependency['file'], dependency['go_h1'])
    return files


def verify_runtime_directory(directory: str | Path) -> dict:
    """Authorize replacement only of an intact runtime with no unrelated entries."""
    directory = _safe_directory(directory, 'Existing runtime destination')
    manifest_path = directory / 'manifest.json'
    if not manifest_path.is_file():
        raise ValueError('Existing runtime destination needs a valid manifest')
    # Do not read binary/source/receipt bytes through any interior link.
    pending = [directory]
    actual_files, actual_dirs = set(), set()
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(directory).as_posix()
            if path.is_symlink() or path.is_junction():
                raise ValueError('Unsafe link in existing runtime inventory')
            if path.is_dir():
                actual_dirs.add(name)
                pending.append(path)
            elif path.is_file():
                actual_files.add(name)
            else:
                raise ValueError('Non-file entry in existing runtime inventory')
    manifest = json.loads(manifest_path.read_bytes())
    if (not isinstance(manifest, dict) or manifest.get('schema_version') != 1
            or manifest.get('platform') != 'windows/amd64'
            or manifest.get('sing_box_version') != '1.12.12' or manifest.get('wintun_version') != '0.14.1'):
        raise ValueError('Invalid existing runtime manifest identity')
    for name, pin in RUNTIME_BINARY_SHA256.items():
        verify_sha256(directory / name, pin)
    source_files = verify_linked_sources(directory, manifest)
    expected_files = RUNTIME_FIXED_FILES | source_files
    files = manifest.get('files')
    if not isinstance(files, dict) or set(files) != expected_files:
        raise ValueError('Existing runtime manifest must match the exact known inventory')
    expected_dirs = {parent.as_posix() for name in expected_files
                     for parent in Path(name).parents if parent != Path('.')}
    if actual_dirs != expected_dirs:
        raise ValueError('Missing or unrelated directory in existing runtime inventory')
    if actual_files != expected_files | {'manifest.json'}:
        raise ValueError('Existing runtime has missing or unrelated files outside its inventory')
    for name, record in files.items():
        if (not isinstance(record, dict) or type(record.get('size')) is not int or record['size'] < 0
                or not isinstance(record.get('sha256'), str)):
            raise ValueError('Invalid existing runtime file receipt')
        path = verify_sha256(directory / name, record['sha256'])
        if path.stat().st_size != record['size']:
            raise ValueError('Existing runtime file size differs from its manifest receipt')
    return manifest


def _source_dependencies(executable: Path, cache: Path, stage: Path) -> list[dict]:
    def acquire(module: tuple[str, str, str]) -> dict:
        name, version, expected_h1 = module
        escaped = ''.join('!' + char.lower() if char.isupper() else char for char in name)
        relative = Path('modules') / escaped / '@v' / (version + '.zip')
        source = cache / relative
        source.parent.mkdir(parents=True, exist_ok=True)
        url = f'https://proxy.golang.org/{escaped}/@v/{version}.zip'
        if not source.exists():
            _download(url, source)
        verify_go_zip(source, expected_h1)
        target = stage / 'sources' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        return {'module': name, 'version': version, 'go_h1': expected_h1,
                'url': url, 'file': target.relative_to(stage).as_posix()}
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(acquire, go_dependencies(executable)))


def _download(url: str, path: Path) -> None:
    request = urllib.request.Request(url, headers={'User-Agent': 'NetFusion-runtime/1.1.0'})
    temporary = path.with_name(path.name + '.partial')
    try:
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open('wb') as stream:
            if not response.geturl().startswith('https://'):
                raise ValueError('Runtime download redirected to an insecure URL')
            shutil.copyfileobj(response, stream)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def verify_wintun_signature(path: Path) -> dict:
    """Read Authenticode without loading the DLL or requesting elevation."""
    if os.name != 'nt':
        return {'status': 'unavailable-platform', 'thumbprint': ''}
    script = (
        "$s=Get-AuthenticodeSignature -LiteralPath $env:NETFUSION_WINTUN_VERIFY_PATH; "
        "[pscustomobject]@{status=$s.Status.ToString();subject=$s.SignerCertificate.Subject;"
        "thumbprint=$s.SignerCertificate.Thumbprint;"
        "timestamp_subject=$s.TimeStamperCertificate.Subject}|ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
        capture_output=True, text=True, timeout=60, check=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        env={**os.environ, 'NETFUSION_WINTUN_VERIFY_PATH': str(path)},
    )
    receipt = json.loads(result.stdout)
    if receipt.get('status') != 'Valid' or receipt.get('thumbprint') != WINTUN_SIGNER_THUMBPRINT:
        raise ValueError(f'Wintun Authenticode verification failed: {receipt}')
    return receipt


def _safe_directory(path: str | Path, label: str) -> Path:
    """Check lexical components before resolving any links or parent traversal."""
    path = Path(path).absolute()
    if '..' in path.parts:
        raise ValueError(f'{label} must not contain parent traversal')
    for item in (path, *path.parents):
        if item.is_symlink() or item.is_junction():
            raise ValueError(f'{label} must not use a symlink or junction')
        if item.exists() and not item.is_dir():
            raise ValueError(f'{label} must be a directory with directory parents')
    return path.resolve()


def fetch_runtime(destination: str | Path, archive_dir: str | Path | None = None) -> dict:
    """Verify every archive before staging only the explicitly allowed files."""
    destination = _safe_directory(destination, 'Runtime destination')
    project = Path(__file__).resolve().parents[1]
    if project.is_relative_to(destination):
        raise ValueError('Runtime destination must not be the project root or an ancestor')
    default_cache = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'NetFusion' / 'RuntimeCache'
    cache = _safe_directory(archive_dir if archive_dir is not None else default_cache, 'Archive cache')
    if cache.is_relative_to(destination) or destination.is_relative_to(cache):
        raise ValueError('Runtime destination and archive cache must not overlap')
    had_previous = destination.exists()
    previous_manifest = (verify_runtime_directory(destination)
                         if had_previous and any(destination.iterdir()) else None)
    cache.mkdir(parents=True, exist_ok=True)
    verified = {}
    for name, asset in ASSETS.items():
        path = cache / name
        if not path.exists():
            _download(asset['url'], path)
        verified[name] = verify_sha256(path, asset['sha256'])
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='netfusion-runtime-', dir=destination.parent) as temporary:
        stage = Path(temporary)
        (stage / 'licenses').mkdir()
        (stage / 'sources').mkdir()
        with zipfile.ZipFile(verified['sing-box-1.12.12-windows-amd64.zip']) as archive:
            (stage / 'sing-box.exe').write_bytes(archive.read('sing-box-1.12.12-windows-amd64/sing-box.exe'))
            (stage / 'licenses' / 'sing-box-LICENSE.txt').write_bytes(archive.read('sing-box-1.12.12-windows-amd64/LICENSE'))
        with zipfile.ZipFile(verified['wintun-0.14.1.zip']) as archive:
            (stage / 'wintun.dll').write_bytes(archive.read('wintun/bin/amd64/wintun.dll'))
            (stage / 'licenses' / 'wintun-LICENSE.txt').write_bytes(archive.read('wintun/LICENSE.txt'))
            (stage / 'licenses' / 'wintun-README.md').write_bytes(archive.read('wintun/README.md'))
        shutil.copyfile(verified['gpl-3.0.txt'], stage / 'licenses' / 'GPL-3.0.txt')
        shutil.copyfile(verified['sing-box-v1.12.12.tar.gz'], stage / 'sources' / 'sing-box-v1.12.12.tar.gz')
        (stage / 'THIRD_PARTY_NOTICES.md').write_text(NOTICE, encoding='utf-8')
        (stage / 'SOURCE_COMPLIANCE.md').write_text(SOURCE_COMPLIANCE, encoding='utf-8')
        signature = verify_wintun_signature(stage / 'wintun.dll')
        sources = _source_dependencies(stage / 'sing-box.exe', cache, stage)
        files = {}
        for path in sorted(stage.rglob('*')):
            if path.is_file():
                with path.open('rb') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                files[path.relative_to(stage).as_posix()] = {'sha256': digest, 'size': path.stat().st_size}
        manifest = {
            'schema_version': 1, 'platform': 'windows/amd64',
            'sing_box_version': '1.12.12', 'wintun_version': '0.14.1',
            'archives': ASSETS, 'files': files, 'wintun_authenticode': signature,
            'source_dependencies': sources,
        }
        (stage / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        verify_runtime_directory(stage)
        _safe_directory(destination, 'Runtime destination')
        if destination.exists() != had_previous:
            raise ValueError('Runtime destination changed while staging')
        current_manifest = (verify_runtime_directory(destination)
                            if had_previous and any(destination.iterdir()) else None)
        if current_manifest != previous_manifest:
            raise ValueError('Runtime destination changed while staging')
        backup = destination.with_name(destination.name + '.backup-' + uuid.uuid4().hex)
        if had_previous:
            os.replace(destination, backup)
        published = False
        try:
            os.replace(stage, destination)
            published = True
            verify_runtime_directory(destination)
        except (OSError, ValueError, zipfile.BadZipFile):
            if published:
                # Preserve the failed candidate rather than deleting any unexpected
                # files that may have appeared; the old runtime is still intact.
                failed = destination.with_name(destination.name + '.failed-' + uuid.uuid4().hex)
                os.replace(destination, failed)
            if had_previous:
                os.replace(backup, destination)
            raise
        else:
            if had_previous:
                if previous_manifest is not None:
                    if verify_runtime_directory(backup) != previous_manifest:
                        raise ValueError('Previous runtime backup changed; retained without deletion')
                elif any(backup.iterdir()):
                    raise ValueError('Previous empty runtime backup contains unrelated files; retained')
                shutil.rmtree(backup)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=Path(__file__).resolve().parents[1] / 'runtime')
    parser.add_argument('--archive-dir', type=Path)
    arguments = parser.parse_args()
    try:
        manifest = fetch_runtime(arguments.destination, arguments.archive_dir)
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f'Runtime acquisition failed: {error}\n')
    print(json.dumps({'destination': str(arguments.destination), 'files': len(manifest['files']),
                      'wintun_signature': manifest['wintun_authenticode']['status']}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
