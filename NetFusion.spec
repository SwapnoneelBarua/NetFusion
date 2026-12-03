# -*- mode: python ; coding: utf-8 -*-
"""One analysis, installed onedir + standalone portable, immutable vendor data."""
import importlib.util
from pathlib import Path
import re

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable,
    VarFileInfo, VarStruct, VSVersionInfo,
)

project = Path(SPEC).resolve().parent
app_version = (project / 'VERSION').read_text(encoding='utf-8').strip()
if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', app_version):
    raise ValueError('VERSION must contain a stable numeric semantic version')
version_tuple = tuple(int(part) for part in app_version.split('.')) + (0,)
portable_name = f'NetFusion-{app_version}-x64'

module_spec = importlib.util.spec_from_file_location('netfusion_release', project / 'tools/package_release.py')
release = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(release)
runtime_files = release.runtime_bundle_files(project)


def version_info(filename):
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=version_tuple, prodvers=version_tuple,
                          mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
        kids=[StringFileInfo([StringTable('040904B0', [
            StringStruct('CompanyName', 'NetFusion'),
            StringStruct('FileDescription', 'NetFusion multi-NIC proxy and optional TUN'),
            StringStruct('FileVersion', app_version),
            StringStruct('InternalName', 'NetFusion'),
            StringStruct('OriginalFilename', filename),
            StringStruct('ProductName', 'NetFusion'),
            StringStruct('ProductVersion', app_version),
        ])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])],
    )


a = Analysis(
    [str(project / 'src/main.py')],
    pathex=[str(project / 'src')],
    binaries=[],
    datas=[(str(project / 'icon/icon.png'), 'icon'),
           (str(project / 'icon/netfusion.ico'), 'icon'),
           (str(project / 'VERSION'), '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[str(project / 'src/qt_dll_bootstrap.py')],
    excludes=[],
    noarchive=False,
    optimize=0,
)
# Append after Analysis to bypass binary reclassification/dependency processing.
# These upstream files must remain byte-identical to the acquisition manifest;
# never apply UPX, strip, or distribution signing to sing-box.exe / wintun.dll.
a.datas += [(f'runtime/{name}', str(path), 'DATA') for name, path in runtime_files.items()]
pyz = PYZ(a.pure)

common = dict(
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=[str(project / 'icon/netfusion.ico')],
)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name='NetFusion',
    contents_directory='_internal',
    version=version_info('NetFusion.exe'),
    **common,
)
coll = COLLECT(
    exe, a.binaries, a.datas,
    strip=False, upx=False, upx_exclude=[], name='NetFusion',
)
portable = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name=portable_name,
    version=version_info(portable_name + '.exe'),
    **common,
)
