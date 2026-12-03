from __future__ import annotations

import importlib
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def runtime_module():
    try:
        return importlib.import_module('fetch_runtime')
    except ModuleNotFoundError:
        pytest.fail('Pinned runtime acquisition has not been implemented')


def test_archive_digest_rejects_modified_bytes_before_extraction(tmp_path):
    runtime = runtime_module()
    archive = tmp_path / 'archive.zip'
    archive.write_bytes(b'tampered archive')
    with pytest.raises(ValueError, match='SHA-256'):
        runtime.verify_sha256(archive, '352c69526b76cd199539c0e02b4042d1acc109cde3a0a671a40af4e24290faa4')
    assert list(tmp_path.iterdir()) == [archive]


def test_acquisition_installs_only_pinned_amd64_assets_with_notices(tmp_path):
    import hashlib
    import json
    import os
    import shutil
    import zipfile

    runtime = runtime_module()
    evidence = Path(os.environ.get('NETFUSION_RUNTIME_CACHE', ROOT / 'runtime' / 'downloads'))
    if not (evidence / 'wintun-0.14.1.zip').exists():
        pytest.skip('Set NETFUSION_RUNTIME_CACHE to official archive cache for acquisition integration test')
    cache = evidence
    destination = tmp_path / 'runtime'
    manifest = runtime.fetch_runtime(destination, archive_dir=cache)
    assert manifest == json.loads((destination / 'manifest.json').read_text('utf-8'))
    assert manifest['sing_box_version'] == '1.12.12'
    assert manifest['wintun_version'] == '0.14.1'
    assert manifest['platform'] == 'windows/amd64'
    assert (destination / 'licenses' / 'sing-box-LICENSE.txt').is_file()
    assert 'Prebuilt Binaries License' in (destination / 'licenses' / 'wintun-LICENSE.txt').read_text()
    assert (destination / 'sources' / 'sing-box-v1.12.12.tar.gz').is_file()
    assert (destination / 'SOURCE_COMPLIANCE.md').is_file()
    with zipfile.ZipFile(cache / 'wintun-0.14.1.zip') as archive:
        assert (destination / 'wintun.dll').read_bytes() == archive.read('wintun/bin/amd64/wintun.dll')
    for filename, receipt in manifest['files'].items():
        payload = (destination / filename).read_bytes()
        assert receipt['sha256'] == hashlib.sha256(payload).hexdigest()
        assert receipt['size'] == len(payload)
    if os.name == 'nt':
        assert manifest['wintun_authenticode']['status'] == 'Valid'
        assert manifest['wintun_authenticode']['thumbprint'] == 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
    assert not list(destination.rglob('arm64'))
    linked = runtime.go_dependencies(destination / 'sing-box.exe')
    sources = manifest['source_dependencies']
    assert {(item['module'], item['version'], item['go_h1']) for item in sources} == set(linked)
    for item in sources:
        source = destination / item['file']
        assert source.is_file()
        runtime.verify_go_zip(source, item['go_h1'])


def test_verified_executable_declares_the_corresponding_go_dependency_sources():
    runtime = runtime_module()
    dependencies = runtime.go_dependencies(ROOT / 'runtime' / 'sing-box.exe')
    assert ('github.com/sagernet/sing-tun', 'v0.7.3', 'h1:MFnAir+l24ElEyxdfwtY8mqvUUL9nPnL9TDYLkOmVes=') in dependencies
    assert ('golang.zx2c4.com/wintun', 'v0.0.0-20230126152724-0fa3db229ce2', 'h1:B82qJJgjvYKsXS9jeunTOisW56dUokqW/FOteYJJ/yg=') in dependencies
    assert len({item[0] for item in dependencies}) == len(dependencies)
    assert all(item[2].startswith('h1:') for item in dependencies)


@pytest.mark.parametrize('destination', [ROOT, *ROOT.parents])
def test_project_and_ancestor_destinations_rejected_before_cache_writes(tmp_path, monkeypatch, destination):
    runtime = runtime_module()
    cache = tmp_path / 'must-not-be-created'

    def forbidden_download(*args):
        pytest.fail('Unsafe destination reached a download')

    monkeypatch.setattr(runtime, '_download', forbidden_download)
    with pytest.raises(ValueError, match='project|ancestor'):
        runtime.fetch_runtime(destination, archive_dir=cache)
    assert not cache.exists()


def _valid_fixture_runtime(directory, runtime, monkeypatch):
    """Small receipts with explicit test pins, not counterfeit official binaries."""
    import base64
    import hashlib
    import json
    import zipfile

    directory.mkdir()
    assets = {
        'sing-box.exe': b'test executable', 'wintun.dll': b'test DLL',
        'licenses/GPL-3.0.txt': b'GPL fixture',
        'licenses/sing-box-LICENSE.txt': b'sing-box fixture',
        'licenses/wintun-LICENSE.txt': b'Wintun fixture',
        'licenses/wintun-README.md': b'Wintun readme fixture',
        'sources/sing-box-v1.12.12.tar.gz': b'upstream fixture',
        'THIRD_PARTY_NOTICES.md': b'notices fixture',
        'SOURCE_COMPLIANCE.md': b'directions fixture',
    }
    for name, data in assets.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    source_name = 'sources/modules/example.org/module/@v/v1.0.0.zip'
    source = directory / source_name
    source.parent.mkdir(parents=True)
    with zipfile.ZipFile(source, 'w') as archive:
        archive.writestr('example.org/module@v1.0.0/LICENSE', b'test module license')
    line = hashlib.sha256(b'test module license').hexdigest() + '  example.org/module@v1.0.0/LICENSE\n'
    h1 = 'h1:' + base64.b64encode(hashlib.sha256(line.encode()).digest()).decode()
    dependency = ('example.org/module', 'v1.0.0', h1)
    monkeypatch.setattr(runtime, 'RUNTIME_BINARY_SHA256', {
        name: hashlib.sha256(assets[name]).hexdigest() for name in ('sing-box.exe', 'wintun.dll')
    }, raising=False)
    monkeypatch.setattr(runtime, 'go_dependencies', lambda executable: [dependency])
    files = {path.relative_to(directory).as_posix(): {
        'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size': path.stat().st_size,
    } for path in directory.rglob('*') if path.is_file()}
    manifest = {
        'schema_version': 1, 'platform': 'windows/amd64',
        'sing_box_version': '1.12.12', 'wintun_version': '0.14.1',
        'files': files, 'source_dependencies': [{
            'module': dependency[0], 'version': dependency[1], 'go_h1': dependency[2], 'file': source_name,
        }],
    }
    (directory / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    return manifest


@pytest.mark.parametrize('kind', ['unvalidated', 'extra-file', 'extra-directory', 'manifest-extra'])
def test_nonempty_destination_cannot_delete_unrelated_contents(tmp_path, monkeypatch, kind):
    import hashlib
    import json

    runtime = runtime_module()
    destination = tmp_path / 'runtime'
    if kind == 'unvalidated':
        destination.mkdir()
    else:
        manifest = _valid_fixture_runtime(destination, runtime, monkeypatch)
    if kind == 'extra-directory':
        (destination / '.git').mkdir()
    else:
        unrelated = destination / 'README.md'
        unrelated.write_bytes(b'preserve me')
        if kind == 'manifest-extra':
            manifest['files']['README.md'] = {'sha256': hashlib.sha256(b'preserve me').hexdigest(), 'size': 11}
            (destination / 'manifest.json').write_text(json.dumps(manifest))
    before = {path.relative_to(destination): path.read_bytes() for path in destination.rglob('*') if path.is_file()}
    cache = tmp_path / 'must-not-be-created'
    monkeypatch.setattr(runtime, '_download', lambda *args: pytest.fail('Unsafe destination reached a download'))
    with pytest.raises(ValueError, match='runtime|inventory|manifest'):
        runtime.fetch_runtime(destination, archive_dir=cache)
    assert not cache.exists()
    assert before == {path.relative_to(destination): path.read_bytes() for path in destination.rglob('*') if path.is_file()}
    if kind == 'extra-directory':
        assert (destination / '.git').is_dir()


@pytest.mark.parametrize('damage', ['sing-box.exe', 'wintun.dll', 'hash', 'size', 'missing-record', 'missing-dependency', 'repinned-source'])
def test_existing_runtime_requires_trusted_binaries_and_complete_receipts_before_download(tmp_path, monkeypatch, damage):
    import hashlib
    import json
    import zipfile

    runtime = runtime_module()
    destination = tmp_path / 'runtime'
    manifest = _valid_fixture_runtime(destination, runtime, monkeypatch)
    if damage in ('sing-box.exe', 'wintun.dll'):
        data = b'untrusted replacement'
        (destination / damage).write_bytes(data)
        manifest['files'][damage] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
    elif damage == 'hash':
        manifest['files']['licenses/GPL-3.0.txt']['sha256'] = 'f' * 64
    elif damage == 'size':
        manifest['files']['licenses/GPL-3.0.txt']['size'] = True
    elif damage == 'missing-record':
        del manifest['files']['licenses/GPL-3.0.txt']
    elif damage == 'missing-dependency':
        manifest['source_dependencies'] = []
    else:
        name = manifest['source_dependencies'][0]['file']
        path = destination / name
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('example.org/module@v1.0.0/LICENSE', b'changed fixture source')
        manifest['files'][name] = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size': path.stat().st_size}
    (destination / 'manifest.json').write_text(json.dumps(manifest))
    before = {path.relative_to(destination): path.read_bytes() for path in destination.rglob('*') if path.is_file()}
    cache = tmp_path / 'must-not-be-created'
    monkeypatch.setattr(runtime, '_download', lambda *args: pytest.fail('Invalid runtime reached a download'))
    with pytest.raises(ValueError):
        runtime.fetch_runtime(destination, archive_dir=cache)
    assert not cache.exists()
    assert before == {path.relative_to(destination): path.read_bytes() for path in destination.rglob('*') if path.is_file()}


def test_project_runtime_child_is_allowed_without_network_or_mutation(tmp_path, monkeypatch):
    runtime = runtime_module()
    destination = ROOT / 'runtime'
    before = runtime.verify_runtime_directory(destination)
    cache = tmp_path / 'empty-cache'

    def reached_acquisition(*args):
        raise OSError('safe destination reached acquisition boundary')

    monkeypatch.setattr(runtime, '_download', reached_acquisition)
    with pytest.raises(OSError, match='safe destination reached acquisition boundary'):
        runtime.fetch_runtime(destination, archive_dir=cache)
    assert cache.is_dir()
    assert runtime.verify_runtime_directory(destination) == before


@pytest.mark.parametrize('kind', ['destination-file', 'parent-file', 'parent-traversal', 'cache-inside-destination', 'same-cache'])
def test_unsafe_destination_paths_are_rejected_before_downloads(tmp_path, monkeypatch, kind):
    runtime = runtime_module()
    destination, cache = tmp_path / 'runtime', tmp_path / 'must-not-be-created'
    if kind == 'destination-file':
        destination.write_bytes(b'preserve file')
    elif kind == 'parent-file':
        destination.parent.joinpath('parent-file').write_bytes(b'preserve parent file')
        destination = tmp_path / 'parent-file' / 'runtime'
    elif kind == 'parent-traversal':
        destination = tmp_path / 'other' / '..' / 'runtime'
    elif kind == 'cache-inside-destination':
        cache = destination / 'cache'
    else:
        cache = destination
    monkeypatch.setattr(runtime, '_download', lambda *args: pytest.fail('Unsafe path reached a download'))
    with pytest.raises(ValueError, match='directory|parent|cache|overlap'):
        runtime.fetch_runtime(destination, archive_dir=cache)
    assert not cache.exists()


@pytest.mark.parametrize('position', ['destination', 'parent', 'cache'])
def test_junction_destination_and_cache_paths_are_rejected_without_downloads(tmp_path, monkeypatch, position):
    import os
    import subprocess

    runtime = runtime_module()
    if os.name != 'nt':
        pytest.skip('Windows junction regression')
    target = tmp_path / 'target'
    target.mkdir()
    link = tmp_path / 'junction'
    subprocess.run(['cmd.exe', '/c', 'mklink', '/J', str(link), str(target)],
                   check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    destination, cache = tmp_path / 'runtime', tmp_path / 'must-not-be-created'
    if position == 'destination':
        destination = link
    elif position == 'parent':
        destination = link / 'runtime'
    else:
        cache = link / 'cache'
    monkeypatch.setattr(runtime, '_download', lambda *args: pytest.fail('Junction path reached a download'))
    try:
        with pytest.raises(ValueError, match='link|junction'):
            runtime.fetch_runtime(destination, archive_dir=cache)
        assert not (target / 'runtime').exists()
        assert not (target / 'cache').exists()
    finally:
        link.rmdir()


def test_existing_runtime_internal_junction_is_rejected_before_inventory_reads(tmp_path, monkeypatch):
    import os
    import subprocess

    runtime = runtime_module()
    if os.name != 'nt':
        pytest.skip('Windows junction regression')
    destination = tmp_path / 'runtime'
    _valid_fixture_runtime(destination, runtime, monkeypatch)
    target = tmp_path / 'moved-licenses'
    (destination / 'licenses').rename(target)
    link = destination / 'licenses'
    subprocess.run(['cmd.exe', '/c', 'mklink', '/J', str(link), str(target)],
                   check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    cache = tmp_path / 'must-not-be-created'
    monkeypatch.setattr(runtime, 'go_dependencies', lambda *args: pytest.fail('Linked inventory read before link rejection'))
    monkeypatch.setattr(runtime, '_download', lambda *args: pytest.fail('Unsafe runtime reached a download'))
    try:
        with pytest.raises(ValueError, match='link|junction'):
            runtime.fetch_runtime(destination, archive_dir=cache)
        assert not cache.exists()
        assert (target / 'GPL-3.0.txt').read_bytes() == b'GPL fixture'
    finally:
        link.rmdir()


def test_failed_published_runtime_verification_restores_previous_runtime(tmp_path, monkeypatch):
    import os

    runtime = runtime_module()
    evidence = Path(os.environ.get('NETFUSION_RUNTIME_CACHE', ROOT / 'runtime' / 'downloads'))
    if not (evidence / 'wintun-0.14.1.zip').exists():
        pytest.skip('Official runtime archive cache required')
    destination = tmp_path / 'runtime'
    manifest = runtime.fetch_runtime(destination, archive_dir=evidence)
    original = runtime.os.replace

    def corrupt_published_candidate(source, target):
        result = original(source, target)
        if Path(target) == destination and Path(source).name.startswith('netfusion-runtime-'):
            (destination / 'sing-box.exe').write_bytes(b'bad published candidate')
        return result

    monkeypatch.setattr(runtime.os, 'replace', corrupt_published_candidate)
    with pytest.raises(ValueError, match='SHA-256'):
        runtime.fetch_runtime(destination, archive_dir=evidence)
    assert runtime.verify_runtime_directory(destination) == manifest
    assert not list(tmp_path.glob('runtime.backup-*'))
    failed = list(tmp_path.glob('runtime.failed-*'))
    assert len(failed) == 1
    assert (failed[0] / 'sing-box.exe').read_bytes() == b'bad published candidate'


def test_destination_revalidated_after_staging_preserves_new_unrelated_files(tmp_path, monkeypatch):
    import os

    runtime = runtime_module()
    evidence = Path(os.environ.get('NETFUSION_RUNTIME_CACHE', ROOT / 'runtime' / 'downloads'))
    if not (evidence / 'wintun-0.14.1.zip').exists():
        pytest.skip('Official runtime archive cache required')
    destination = tmp_path / 'runtime'
    runtime.fetch_runtime(destination, archive_dir=evidence)
    original = runtime._source_dependencies

    def introduce_unrelated_file(*args):
        result = original(*args)
        (destination / 'README.md').write_bytes(b'created while staging')
        return result

    monkeypatch.setattr(runtime, '_source_dependencies', introduce_unrelated_file)
    with pytest.raises(ValueError, match='unrelated|changed'):
        runtime.fetch_runtime(destination, archive_dir=evidence)
    assert (destination / 'README.md').read_bytes() == b'created while staging'
    assert not list(tmp_path.glob('runtime.backup-*'))


def test_backup_cleanup_preserves_unrelated_files_added_during_publication(tmp_path, monkeypatch):
    import os

    runtime = runtime_module()
    evidence = Path(os.environ.get('NETFUSION_RUNTIME_CACHE', ROOT / 'runtime' / 'downloads'))
    if not (evidence / 'wintun-0.14.1.zip').exists():
        pytest.skip('Official runtime archive cache required')
    destination = tmp_path / 'runtime'
    runtime.fetch_runtime(destination, archive_dir=evidence)
    original = runtime.os.replace

    def introduce_backup_file(source, target):
        result = original(source, target)
        if Path(target) == destination and Path(source).name.startswith('netfusion-runtime-'):
            backup, = tmp_path.glob('runtime.backup-*')
            (backup / 'README.md').write_bytes(b'preserve backup addition')
        return result

    monkeypatch.setattr(runtime.os, 'replace', introduce_backup_file)
    with pytest.raises(ValueError, match='unrelated'):
        runtime.fetch_runtime(destination, archive_dir=evidence)
    backup, = tmp_path.glob('runtime.backup-*')
    assert (backup / 'README.md').read_bytes() == b'preserve backup addition'
    runtime.verify_runtime_directory(destination)


def test_failed_runtime_directory_publication_restores_previous_runtime(tmp_path, monkeypatch):
    import os

    runtime = runtime_module()
    evidence = Path(os.environ.get('NETFUSION_RUNTIME_CACHE', ROOT / 'runtime' / 'downloads'))
    if not (evidence / 'wintun-0.14.1.zip').exists():
        pytest.skip('Official runtime archive cache required')
    destination = tmp_path / 'runtime'
    manifest = runtime.fetch_runtime(destination, archive_dir=evidence)
    old = destination / 'sing-box.exe'
    previous = old.read_bytes()
    original = runtime.os.replace

    def reject_directory_install(source, target):
        if Path(target) == destination and Path(source).name.startswith('netfusion-runtime-'):
            raise OSError('injected publication failure')
        return original(source, target)

    monkeypatch.setattr(runtime.os, 'replace', reject_directory_install)
    with pytest.raises(OSError, match='injected publication failure'):
        runtime.fetch_runtime(destination, archive_dir=evidence)
    assert old.read_bytes() == previous
    assert {path.relative_to(destination).as_posix() for path in destination.rglob('*') if path.is_file()} == set(manifest['files']) | {'manifest.json'}
    assert not list(tmp_path.glob('runtime.backup-*'))
