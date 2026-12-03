"""Build the local corresponding-source companion; no downloads or execution.

The explicit inventory below covers maintained tracked files and the intended
v1.1.0 additions. It deliberately never walks the project directory. Additional
reviewed source files can be included with --project-file (repeatable).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import zipfile

if __package__:
    from .fetch_runtime import go_dependencies, verify_linked_sources
else:
    # PyInstaller executes this file through an isolated spec module, without
    # placing tools/ on sys.path. Load the reviewed sibling by its exact path.
    import importlib.util
    import sys
    _runtime_spec = importlib.util.spec_from_file_location(
        "netfusion_release_runtime", Path(__file__).resolve().with_name("fetch_runtime.py"))
    _runtime_module = importlib.util.module_from_spec(_runtime_spec)
    sys.modules[_runtime_spec.name] = _runtime_module
    _runtime_spec.loader.exec_module(_runtime_module)
    go_dependencies = _runtime_module.go_dependencies
    verify_linked_sources = _runtime_module.verify_linked_sources


PROJECT_FILES = (
    '.gitignore', 'README.md', 'ROADMAP.md', 'VERSION', 'requirements.txt',
    'requirements-build.txt', 'requirements-dev.txt', 'build_windows.ps1',
    'NetFusion.spec', 'installer/NetFusion.iss', 'icon/icon.png', 'icon/netfusion.ico',
    'src/main.py', 'src/proxy_engine.py', 'src/proxy_settings.py',
    'src/qt_dll_bootstrap.py', 'src/icmp_probe.py', 'src/network_monitor.py',
    'src/proxy_guardian.py', 'src/routing_rules.py', 'src/tun_manager.py', 'src/udp_proxy.py',
    'tests/test_app_state.py', 'tests/test_proxy_engine.py', 'tests/test_proxy_settings.py',
    'tests/test_icmp_probe.py', 'tests/test_network_monitor.py', 'tests/test_proxy_guardian.py',
    'tests/test_routing_rules.py', 'tests/test_runtime_assets.py', 'tests/test_tun_manager.py',
    'tests/test_udp_proxy.py', 'tests/test_release_packaging.py', 'tests/test_entrypoints.py',
    'tools/build_icon.py', 'tools/fetch_runtime.py', 'tools/package_release.py', 'tools/qualify_windows.py', 'tools/verify_release.py',
    'docs/ARCHITECTURE-v1.1.0.md', 'docs/REVIEW-v1.1.0.md',
    'src/bounded_resolver.py', 'tests/test_proxy_cleanup_state.py',
    'tests/tun_dns_probe.py', 'tests/tun_dns_fixtures/README.md',
    'tests/tun_dns_fixtures/test-cert.pem', 'tests/tun_dns_fixtures/test-key.pem',
)


REQUIRED_PROJECT_FILES = tuple(name for name in PROJECT_FILES
                               if name not in ('.gitignore', 'docs/REVIEW-v1.1.0.md'))
RUNTIME_BINARY_SHA256 = {
    'sing-box.exe': 'f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747',
    'wintun.dll': 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
}
REQUIRED_RUNTIME_FILES = (
    'sing-box.exe', 'wintun.dll', 'licenses/GPL-3.0.txt',
    'licenses/sing-box-LICENSE.txt', 'licenses/wintun-LICENSE.txt',
    'THIRD_PARTY_NOTICES.md', 'SOURCE_COMPLIANCE.md',
    'sources/sing-box-v1.12.12.tar.gz',
)


def _checked_path(root: Path, name: str) -> Path:
    if (not isinstance(name, str) or not name or '\\' in name or ':' in name
            or PurePosixPath(name).is_absolute() or any(part in ('', '.', '..') for part in name.split('/'))):
        raise ValueError(f'Unsafe relative source path: {name!r}')
    path = root / name
    if not path.resolve().is_relative_to(root) or any(item.is_symlink() for item in (path, *path.parents) if item != root):
        raise ValueError(f'Unsafe source link: {name}')
    if not path.is_file():
        raise ValueError(f'Missing release asset: {name}')
    return path


def _verify_linked_sources(directory: Path, manifest: dict) -> None:
    """Use the trusted binary's inventory, never the manifest as its own oracle."""
    verify_linked_sources(directory, manifest, inventory_backend=go_dependencies)


def _runtime_contents(project: Path) -> tuple[bytes, dict, dict[str, bytes]]:
    directory = project / 'runtime'
    manifest_bytes = _checked_path(directory, 'manifest.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    if (not isinstance(manifest, dict) or manifest.get('schema_version') != 1
            or manifest.get('platform') != 'windows/amd64'
            or manifest.get('sing_box_version') != '1.12.12' or manifest.get('wintun_version') != '0.14.1'):
        raise ValueError('Runtime manifest must identify schema 1, Windows amd64, sing-box 1.12.12 and Wintun 0.14.1')
    files = manifest.get('files')
    if not isinstance(files, dict) or not set(REQUIRED_RUNTIME_FILES).issubset(files):
        raise ValueError('Runtime manifest is missing required runtime/source/license records')
    dependencies = manifest.get('source_dependencies')
    if not isinstance(dependencies, list) or not dependencies:
        raise ValueError('Runtime manifest is missing dependency sources')
    for dependency in dependencies:
        name = dependency.get('file') if isinstance(dependency, dict) else None
        if not isinstance(name, str) or not name.startswith('sources/modules/') or name not in files:
            raise ValueError('Runtime dependency source must be present in the hashed manifest files')
    contents = {}
    seen = set()
    for name, record in sorted(files.items()):
        path = _checked_path(directory, name)
        if name.casefold() in seen:
            raise ValueError(f'Case-colliding runtime path: {name}')
        seen.add(name.casefold())
        if (not isinstance(record, dict) or not isinstance(record.get('sha256'), str)
                or not re.fullmatch(r'[0-9a-f]{64}', record['sha256'])
                or type(record.get('size')) is not int or record['size'] < 0):
            raise ValueError(f'Invalid SHA-256/size runtime record: {name}')
        data = path.read_bytes()
        if len(data) != record['size']:
            raise ValueError(f'Runtime asset size mismatch: {name}')
        if hashlib.sha256(data).hexdigest() != record['sha256']:
            raise ValueError(f'Runtime asset SHA-256 mismatch: {name}')
        if name in RUNTIME_BINARY_SHA256 and record['sha256'] != RUNTIME_BINARY_SHA256[name]:
            raise ValueError(f'Runtime binary differs from the trusted pinned release: {name}')
        contents[name] = data
    _verify_linked_sources(directory, manifest)
    return manifest_bytes, manifest, contents


def runtime_bundle_files(project: str | Path) -> dict[str, Path]:
    """Verify the full acquisition, but never embed vendor source archives."""
    project = Path(project).resolve()
    _, _, contents = _runtime_contents(project)
    files = {name: project / 'runtime' / name for name in contents if not name.startswith('sources/')}
    files['manifest.json'] = project / 'runtime/manifest.json'
    return dict(sorted(files.items()))


def package_sources(project: str | Path, output_directory: str | Path,
                    project_files: tuple[str, ...] = ()) -> Path:
    """Package exact source bytes using stable POSIX names and ZIP timestamps."""
    project = Path(project).resolve()
    version = _checked_path(project, 'VERSION').read_text(encoding='utf-8').strip()
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('VERSION must contain a stable numeric semantic version')
    for name in REQUIRED_PROJECT_FILES:
        _checked_path(project, name)
    contents = {name: _checked_path(project, name).read_bytes()
                for name in PROJECT_FILES if (project / name).exists()}
    for name in project_files:
        contents[name] = _checked_path(project, name).read_bytes()
    manifest_bytes, runtime_manifest, runtime_contents = _runtime_contents(project)
    contents['runtime/manifest.json'] = manifest_bytes
    for name, data in runtime_contents.items():
        if name.startswith(('sources/', 'licenses/')) or name.endswith('.md'):
            contents['runtime/' + name] = data
    metadata = {
        'schema_version': 1, 'app_version': version,
        'runtime_manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(),
        'files': {name: {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
                  for name, data in sorted(contents.items())},
    }
    contents['RELEASE_SOURCE_MANIFEST.json'] = (json.dumps(metadata, indent=2, sort_keys=True) + '\n').encode('utf-8')
    output_directory = Path(output_directory).resolve()
    output_directory.mkdir(parents=True, exist_ok=True)
    output = output_directory / f'NetFusion-{version}-source.zip'
    if output.with_suffix('.zip.sha256').exists():
        raise FileExistsError(f'Release checksum already exists: {output.name}.sha256')
    with zipfile.ZipFile(output, 'x') as archive:
        for name, data in sorted(contents.items()):
            info = zipfile.ZipInfo(f'NetFusion-{version}-source/{name}', (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data, compresslevel=9)
    output.with_suffix('.zip.sha256').write_text(
        f'{hashlib.sha256(output.read_bytes()).hexdigest()}  {output.name}\n', encoding='ascii', newline='\n')
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output-directory', type=Path, required=True)
    parser.add_argument('--project-file', action='append', default=[],
                        help='Additional reviewed project-relative source file (repeatable)')
    arguments = parser.parse_args(argv)
    try:
        path = package_sources(arguments.project_root, arguments.output_directory,
                               tuple(arguments.project_file))
    except (OSError, ValueError) as error:
        parser.exit(1, f'Source packaging failed: {error}\n')
    with zipfile.ZipFile(path) as archive:
        metadata = json.loads(archive.read(f'{path.stem}/RELEASE_SOURCE_MANIFEST.json'))
    print(json.dumps({'source_zip': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                      'files': len(metadata['files']), 'runtime_manifest_sha256': metadata['runtime_manifest_sha256']},
                     indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
