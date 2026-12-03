"""Release packaging tests use small local fixtures, never download assets."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import base64
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
PROJECT_FILES = (
    'README.md', 'ROADMAP.md', 'VERSION', 'requirements.txt',
    'requirements-build.txt', 'requirements-dev.txt', 'build_windows.ps1',
    'NetFusion.spec', 'installer/NetFusion.iss', 'icon/icon.png',
    'icon/netfusion.ico', 'src/main.py', 'src/qt_dll_bootstrap.py',
    'tests/test_release_packaging.py', 'tools/build_icon.py',
    'tools/fetch_runtime.py', 'tools/package_release.py', 'tools/qualify_windows.py', 'tools/verify_release.py',
    'docs/ARCHITECTURE-v1.1.0.md',
    'src/proxy_engine.py', 'src/proxy_settings.py', 'src/icmp_probe.py',
    'src/network_monitor.py', 'src/proxy_guardian.py', 'src/routing_rules.py',
    'src/tun_manager.py', 'src/udp_proxy.py',
    'tests/test_app_state.py', 'tests/test_proxy_engine.py', 'tests/test_proxy_settings.py',
    'tests/test_icmp_probe.py', 'tests/test_network_monitor.py', 'tests/test_proxy_guardian.py',
    'tests/test_routing_rules.py', 'tests/test_runtime_assets.py', 'tests/test_tun_manager.py',
    'tests/test_udp_proxy.py', 'tests/test_entrypoints.py',
    'docs/REVIEW-v1.1.0.md', 'src/bounded_resolver.py',
    'tests/test_proxy_cleanup_state.py', 'tests/tun_dns_probe.py',
    'tests/tun_dns_fixtures/README.md', 'tests/tun_dns_fixtures/test-cert.pem',
    'tests/tun_dns_fixtures/test-key.pem',
)


def fixture_source(module):
    buffer = io.BytesIO()
    name = f'{module}@v1.0.0/LICENSE'
    payload = f'fixture license for {module}'.encode()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr(name, payload)
    line = f'{hashlib.sha256(payload).hexdigest()}  {name}\n'.encode()
    h1 = 'h1:' + base64.b64encode(hashlib.sha256(line).digest()).decode()
    return buffer.getvalue(), h1


SOURCE_FIXTURES = {name: fixture_source(name) for name in ('example.org/module', 'example.org/other')}
LINKED_FIXTURE_DEPENDENCIES = [(name, 'v1.0.0', h1) for name, (_, h1) in SOURCE_FIXTURES.items()]


def packaging():
    path = ROOT / 'tools/package_release.py'
    assert path.is_file(), 'The corresponding-source packager is not implemented'
    spec = importlib.util.spec_from_file_location('netfusion_release_packaging', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Unit fixtures do not impersonate the real vendor binaries. Their trusted
    # pins are injected here; the real smoke test uses production constants.
    module.RUNTIME_BINARY_SHA256 = {
        'sing-box.exe': hashlib.sha256(b'fixture runtime executable').hexdigest(),
        'wintun.dll': hashlib.sha256(b'fixture runtime DLL').hexdigest(),
    }
    # Only the binary inventory reader is injected: ZIP/h1 validation remains real.
    module.go_dependencies = lambda executable: list(LINKED_FIXTURE_DEPENDENCIES)
    return module


@pytest.fixture
def project(tmp_path):
    root = tmp_path / 'project'
    root.mkdir()
    for name in PROJECT_FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('1.1.0\n' if name == 'VERSION' else f'fixture: {name}\n', encoding='utf-8')
    assets = {
        'sing-box.exe': b'fixture runtime executable',
        'wintun.dll': b'fixture runtime DLL',
        'licenses/GPL-3.0.txt': b'fixture GPL license',
        'licenses/sing-box-LICENSE.txt': b'fixture upstream notice',
        'licenses/wintun-LICENSE.txt': b'fixture Wintun license',
        'THIRD_PARTY_NOTICES.md': b'fixture notices',
        'SOURCE_COMPLIANCE.md': b'fixture build directions',
        'sources/sing-box-v1.12.12.tar.gz': b'fixture upstream source archive',
    }
    assets.update({f'sources/modules/{name}/@v/v1.0.0.zip': data
                   for name, (data, _) in SOURCE_FIXTURES.items()})
    records = {}
    for name, data in assets.items():
        path = root / 'runtime' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        records[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
    manifest = {
        'schema_version': 1, 'platform': 'windows/amd64',
        'sing_box_version': '1.12.12', 'wintun_version': '0.14.1',
        'files': records,
        'source_dependencies': [{'module': name, 'version': 'v1.0.0', 'go_h1': h1,
                                 'file': f'sources/modules/{name}/@v/v1.0.0.zip'}
                                for name, (_, h1) in SOURCE_FIXTURES.items()],
    }
    (root / 'runtime/manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    # Secrets, caches, generated outputs and random untracked files are not intended sources.
    for name in ('.env', 'src/secrets.py', 'tools/version_info.generated.txt',
                 'build/generated.py', 'dist/NetFusion.exe', 'tests/__pycache__/cached.pyc'):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'not for distribution')
    return root


@pytest.mark.parametrize('entrypoint', ['package_sources', 'runtime_bundle_files'])
def test_truncated_manifest_cannot_omit_a_binary_linked_source(project, tmp_path, entrypoint):
    module = packaging()
    path = project / 'runtime/manifest.json'
    manifest = json.loads(path.read_text())
    omitted = manifest['source_dependencies'].pop()
    del manifest['files'][omitted['file']]
    (project / 'runtime' / omitted['file']).unlink()
    path.write_text(json.dumps(manifest))
    output = tmp_path / 'release'
    arguments = (project, output) if entrypoint == 'package_sources' else (project,)
    with pytest.raises(ValueError, match='binary-linked|linked.*inventory'):
        getattr(module, entrypoint)(*arguments)
    assert not output.exists()


@pytest.mark.parametrize('entrypoint', ['package_sources', 'runtime_bundle_files'])
def test_source_sha_receipt_cannot_repin_binary_linked_go_h1(project, tmp_path, entrypoint):
    module = packaging()
    manifest_path = project / 'runtime/manifest.json'
    manifest = json.loads(manifest_path.read_text())
    name = manifest['source_dependencies'][0]['file']
    path = project / 'runtime' / name
    with zipfile.ZipFile(path, 'w') as archive:
        archive.writestr('example.org/module@v1.0.0/LICENSE', b'changed source with a valid ZIP')
    manifest['files'][name] = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size': path.stat().st_size}
    manifest_path.write_text(json.dumps(manifest))
    output = tmp_path / 'release'
    arguments = (project, output) if entrypoint == 'package_sources' else (project,)
    with pytest.raises(ValueError, match='Go source h1 mismatch'):
        getattr(module, entrypoint)(*arguments)
    assert not output.exists()


@pytest.mark.parametrize('change', ['module', 'version', 'go_h1', 'duplicate', 'path'])
def test_linked_source_verifier_rejects_identity_or_canonical_path_mismatches(project, change):
    module = packaging()
    manifest = json.loads((project / 'runtime/manifest.json').read_text())
    dependency = manifest['source_dependencies'][0]
    if change == 'duplicate':
        manifest['source_dependencies'].append(dict(dependency))
    elif change == 'path':
        dependency['file'] = 'sources/modules/example.org/unrelated/@v/v1.0.0.zip'
    else:
        dependency[change] = {'module': 'example.org/unrelated', 'version': 'v9.0.0',
                              'go_h1': 'h1:' + 'A' * 43 + '='}[change]
        if change in ('module', 'version'):
            dependency['file'] = f"sources/modules/{dependency['module']}/@v/{dependency['version']}.zip"
    with pytest.raises(ValueError, match='binary-linked|duplicate|source path'):
        module._verify_linked_sources(project / 'runtime', manifest)


def test_linked_source_verifier_checks_every_zip_against_its_binary_h1(project, monkeypatch):
    module = packaging()
    helper = sys.modules[module.verify_linked_sources.__module__]
    original = helper.verify_go_zip
    checked = []

    def verify(path, pin):
        checked.append((path.relative_to(project / 'runtime').as_posix(), pin))
        return original(path, pin)

    monkeypatch.setattr(helper, 'verify_go_zip', verify)
    manifest = json.loads((project / 'runtime/manifest.json').read_text())
    module._verify_linked_sources(project / 'runtime', manifest)
    assert checked == [(dependency['file'], dependency['go_h1']) for dependency in manifest['source_dependencies']]


def test_source_companion_is_deterministic_and_hashes_exact_contents(project, tmp_path):
    module = packaging()
    first = module.package_sources(project, tmp_path / 'first')
    second = module.package_sources(project, tmp_path / 'second')
    assert first.name == 'NetFusion-1.1.0-source.zip'
    assert first.read_bytes() == second.read_bytes()
    prefix = 'NetFusion-1.1.0-source/'
    with zipfile.ZipFile(first) as archive:
        names = archive.namelist()
        assert names == sorted(names)
        assert len(names) == len(set(names))
        assert all(name.startswith(prefix) and '\\' not in name and '..' not in name.split('/') for name in names)
        for name in PROJECT_FILES:
            assert prefix + name in names
        manifest = json.loads(archive.read(prefix + 'RELEASE_SOURCE_MANIFEST.json'))
        assert manifest['app_version'] == '1.1.0'
        assert manifest['runtime_manifest_sha256'] == hashlib.sha256((project / 'runtime/manifest.json').read_bytes()).hexdigest()
        assert set(manifest['files']) == {name.removeprefix(prefix) for name in names} - {'RELEASE_SOURCE_MANIFEST.json'}
        for name, record in manifest['files'].items():
            data = archive.read(prefix + name)
            assert record == {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
        runtime_manifest = json.loads((project / 'runtime/manifest.json').read_text())
        for name, record in runtime_manifest['files'].items():
            if name.startswith(('sources/', 'licenses/')) or name.endswith('.md'):
                assert manifest['files']['runtime/' + name] == record
        assert not any('secrets' in name or 'cached' in name or name.endswith(('.exe', '.dll', '.pyc')) for name in names)
        assert prefix + 'runtime/manifest.json' in names
        assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in archive.infolist())
    checksum = first.with_suffix('.zip.sha256').read_text(encoding='ascii')
    assert checksum == f'{hashlib.sha256(first.read_bytes()).hexdigest()}  {first.name}\n'


@pytest.mark.parametrize('asset', ['sing-box.exe', 'sources/sing-box-v1.12.12.tar.gz',
                                  'licenses/GPL-3.0.txt', 'THIRD_PARTY_NOTICES.md'])
@pytest.mark.parametrize('damage', ['missing', 'hash', 'size'])
def test_rejects_missing_or_changed_manifest_assets_before_writing(project, tmp_path, asset, damage):
    path = project / 'runtime' / asset
    if damage == 'missing':
        path.unlink()
    elif damage == 'hash':
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    else:
        path.write_bytes(path.read_bytes() + b'x')
    output = tmp_path / 'release'
    with pytest.raises(ValueError, match='Missing|SHA-256|size'):
        packaging().package_sources(project, output)
    assert not output.exists()


@pytest.mark.parametrize('case', ['version', 'schema', 'platform', 'runtime-version',
                                  'missing-notice-record', 'missing-upstream-record',
                                  'missing-dependency-record', 'unsafe-path', 'absolute-path',
                                  'backslash-path', 'bad-hash', 'bad-size', 'missing-build-script'])
def test_rejects_invalid_release_inputs(project, tmp_path, case):
    manifest_path = project / 'runtime/manifest.json'
    manifest = json.loads(manifest_path.read_text())
    if case == 'version':
        (project / 'VERSION').write_text('../1.1.0')
    elif case == 'schema':
        manifest['schema_version'] = 2
    elif case == 'platform':
        manifest['platform'] = 'linux/amd64'
    elif case == 'runtime-version':
        manifest['sing_box_version'] = '1.12.13'
    elif case == 'missing-notice-record':
        del manifest['files']['THIRD_PARTY_NOTICES.md']
    elif case == 'missing-upstream-record':
        del manifest['files']['sources/sing-box-v1.12.12.tar.gz']
    elif case == 'missing-dependency-record':
        manifest['source_dependencies'][0]['file'] = 'sources/modules/missing.zip'
    elif case in ('unsafe-path', 'absolute-path', 'backslash-path'):
        name = {'unsafe-path': '../README.md', 'absolute-path': str(project / 'README.md'),
                'backslash-path': 'licenses\\GPL-3.0.txt'}[case]
        data = (project / 'README.md').read_bytes() if case != 'backslash-path' else (project / 'runtime/licenses/GPL-3.0.txt').read_bytes()
        manifest['files'][name] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
    elif case == 'bad-hash':
        manifest['files']['sing-box.exe']['sha256'] = 'ABC'
    elif case == 'bad-size':
        manifest['files']['sing-box.exe']['size'] = True
    else:
        (project / 'build_windows.ps1').unlink()
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        packaging().package_sources(project, tmp_path / 'release')


def test_manifest_cannot_repin_upstream_binary(project, tmp_path):
    module = packaging()
    path = project / 'runtime/sing-box.exe'
    path.write_bytes(b'changed runtime executable')
    manifest_path = project / 'runtime/manifest.json'
    manifest = json.loads(manifest_path.read_text())
    manifest['files']['sing-box.exe'] = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                        'size': path.stat().st_size}
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='pinned'):
        module.package_sources(project, tmp_path / 'release')


def test_binary_bundle_excludes_vendor_sources_but_keeps_manifest_and_notices(project):
    module = packaging()
    assert hasattr(module, 'runtime_bundle_files'), 'Verified runtime bundle inventory is missing'
    files = module.runtime_bundle_files(project)
    assert 'manifest.json' in files
    assert {'sing-box.exe', 'wintun.dll', 'licenses/GPL-3.0.txt',
            'THIRD_PARTY_NOTICES.md', 'SOURCE_COMPLIANCE.md'}.issubset(files)
    assert not any(name.startswith('sources/') for name in files)
    assert all(path.is_file() and path.is_relative_to(project / 'runtime') for path in files.values())


def test_existing_source_release_is_never_silently_replaced(project, tmp_path):
    module = packaging()
    output = module.package_sources(project, tmp_path / 'release')
    previous = output.read_bytes()
    with pytest.raises(FileExistsError):
        module.package_sources(project, output.parent)
    assert output.read_bytes() == previous


def test_missing_project_implementation_is_rejected(project, tmp_path):
    (project / 'src/proxy_engine.py').unlink()
    with pytest.raises(ValueError, match='Missing'):
        packaging().package_sources(project, tmp_path / 'release')


def test_cli_includes_explicit_reviewed_addition_and_reports_hash(project, tmp_path, capsys):
    module = packaging()
    assert hasattr(module, 'main'), 'Source packaging CLI is missing'
    extra = project / 'docs/BUILD.md'
    extra.write_text('additional build directions', encoding='utf-8')
    output = tmp_path / 'release'
    assert module.main(['--project-root', str(project), '--output-directory', str(output),
                        '--project-file', 'docs/BUILD.md']) == 0
    receipt = json.loads(capsys.readouterr().out)
    path = Path(receipt['source_zip'])
    assert receipt['sha256'] == hashlib.sha256(path.read_bytes()).hexdigest()
    with zipfile.ZipFile(path) as archive:
        assert archive.read('NetFusion-1.1.0-source/docs/BUILD.md') == extra.read_bytes()


def test_spec_configures_both_artifacts_without_transforming_vendor_binaries():
    pytest.importorskip('PyInstaller')
    analyses, executables, collections = [], [], []

    def analysis(*args, **kwargs):
        result = SimpleNamespace(pure=[], scripts=[], binaries=[], datas=[])
        analyses.append((args, kwargs, result))
        return result

    def exe(*args, **kwargs):
        result = SimpleNamespace(args=args, options=kwargs)
        executables.append(result)
        return result

    def collect(*args, **kwargs):
        collections.append((args, kwargs))
        return SimpleNamespace()

    runpy.run_path(str(ROOT / 'NetFusion.spec'), init_globals={
        'SPEC': str(ROOT / 'NetFusion.spec'), 'Analysis': analysis,
        'PYZ': lambda *args: SimpleNamespace(), 'EXE': exe, 'COLLECT': collect,
    })
    assert len(executables) == 2, 'Spec must produce onedir and standalone portable EXEs'
    installed, portable = executables
    assert installed.options['name'] == 'NetFusion'
    assert installed.options['exclude_binaries'] is True
    assert installed.options['contents_directory'] == '_internal'
    assert portable.options['name'] == 'NetFusion-1.1.0-x64'
    assert portable.options.get('exclude_binaries', False) is False
    assert len(collections) == 1 and collections[0][1]['name'] == 'NetFusion'
    for executable in executables:
        assert executable.options['upx'] is False and executable.options['strip'] is False
        assert executable.options['console'] is False
        assert '1.1.0' in str(executable.options['version'])
    _, options, result = analyses[0]
    assert str(ROOT / 'src/qt_dll_bootstrap.py') in options['runtime_hooks']
    assert any(Path(source).name == 'VERSION' for source, destination in options['datas'])
    vendor = {name: (source, kind) for name, source, kind in result.datas if name.startswith('runtime/')}
    assert 'runtime/sing-box.exe' in vendor and 'runtime/wintun.dll' in vendor
    assert all(kind == 'DATA' for source, kind in vendor.values())
    assert not any(name.startswith('runtime/sources/') for name in vendor)


def test_build_script_is_fail_closed_and_uses_pinned_spec_and_app_only_signing():
    script = (ROOT / 'build_windows.ps1').read_text(encoding='utf-8-sig')
    assert '3.14.8' in script
    assert 'dist-v$appVersion' in script
    assert 'Output directory is not empty' in script
    assert 'NetFusion.spec' in script and '--onedir' not in script
    assert 'requirements-dev.txt' in script
    assert 'package_release.py' in script
    assert '$appExecutable, $portablePath' in script
    assert '$codeFiles' not in script
    assert 'CArchiveReader' in script
    assert '$env:PATH = $originalPath' in script

def test_source_inventory_covers_maintained_review_additions():
    module = packaging()
    additions = {
        'src/bounded_resolver.py', 'tests/test_proxy_cleanup_state.py',
        'tests/tun_dns_probe.py', 'tests/tun_dns_fixtures/test-cert.pem',
        'tests/tun_dns_fixtures/test-key.pem', 'docs/REVIEW-v1.1.0.md',
    }
    assert additions <= set(module.PROJECT_FILES), f'Missing reviewed sources: {sorted(additions - set(module.PROJECT_FILES))}'


def test_live_qualification_harness_is_in_corresponding_source_inventory():
    module = packaging()
    assert 'tools/qualify_windows.py' in module.PROJECT_FILES, 'Source companion omitted the maintained live qualification tool'
    assert 'tools/verify_release.py' in module.PROJECT_FILES, 'Source companion omitted the passive release verifier'

def test_packager_imports_by_spec_without_tools_on_python_path():
    import subprocess
    import sys
    code = "import importlib.util; s=importlib.util.spec_from_file_location('isolated_release', " + repr(str(ROOT / 'tools/package_release.py')) + "); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(len(m.runtime_bundle_files(" + repr(str(ROOT)) + ")))"
    result = subprocess.run([sys.executable, '-I', '-c', code], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert int(result.stdout.strip()) > 0


