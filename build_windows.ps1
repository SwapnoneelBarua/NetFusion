param(
    [string]$PythonExecutable,
    [switch]$UseExistingEnvironment,
    [string]$OutputDirectory,
    [string]$InnoSetupCompiler,
    [string[]]$AdditionalSourceFiles = @()
)

$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $project
try {
    $appVersion = (Get-Content -LiteralPath (Join-Path $project "VERSION") -Raw).Trim()
    if ($appVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
        throw "VERSION must contain a stable numeric semantic version (for example 1.1.0). Found: $appVersion"
    }

    # Refuse to replace any prior distribution, including an interrupted build.
    if (-not $OutputDirectory) { $OutputDirectory = Join-Path $project "dist-v$appVersion" }
    if (-not [IO.Path]::IsPathRooted($OutputDirectory)) {
        $OutputDirectory = Join-Path $project $OutputDirectory
    }
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    if (Test-Path -LiteralPath $OutputDirectory) {
        if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container) -or
            @(Get-ChildItem -LiteralPath $OutputDirectory -Force).Count -gt 0) {
            throw "Output directory is not empty: $OutputDirectory. Choose a new -OutputDirectory; nothing was replaced."
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $project 'runtime\manifest.json'))) {
        throw "Pinned runtime is missing. Run tools/fetch_runtime.py separately before building."
    }

    # Discover Inno before dependency installation or expensive EXE builds.
    if ($InnoSetupCompiler) {
        $compilerPath = (Resolve-Path -LiteralPath $InnoSetupCompiler).Path
    } else {
        $compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($compiler) {
            $compilerPath = $compiler.Source
        } else {
            $candidates = @(
                "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
                "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                "$env:ProgramFiles\Inno Setup 7\ISCC.exe",
                "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
            )
            $compilerPath = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        }
    }
    if (-not $compilerPath) {
        throw "Inno Setup is required. Install it or supply -InnoSetupCompiler with the path to ISCC.exe."
    }

    # Default: CPython 3.14.8 x64 with all runtime/build/test dependencies pinned.
    # Existing mode accepts CPython 3.14.x but never installs or changes packages.
    if ($UseExistingEnvironment) {
        if (-not $PythonExecutable) { $PythonExecutable = Join-Path $project '.venv\Scripts\python.exe' }
        $python = (Resolve-Path -LiteralPath $PythonExecutable).Path
    } else {
        if ($PythonExecutable) {
            throw "Use -PythonExecutable together with -UseExistingEnvironment."
        }
        $buildVenv = Join-Path $project '.venv-build314'
        $python = Join-Path $buildVenv 'Scripts\python.exe'
        $uv = Get-Command uv -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $python)) {
            if ($uv) {
                & $uv.Source venv $buildVenv --python 3.14.8
            } else {
                & py -3.14 -m venv $buildVenv
            }
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $python)) {
                throw "CPython 3.14.8 x64 is required; install that patch version or use uv."
            }
        }
        $pythonVersion = & $python -c "import sys; print('.'.join(map(str, sys.version_info[:3])))"
        if ($LASTEXITCODE -ne 0 -or $pythonVersion.Trim() -ne '3.14.8') {
            throw "The default environment must use CPython 3.14.8; found $pythonVersion. Use a fresh build venv."
        }
        if ($uv) {
            & $uv.Source pip install --python $python -r requirements.txt -r requirements-build.txt -r requirements-dev.txt
        } else {
            & $python -m pip install -r requirements.txt -r requirements-build.txt -r requirements-dev.txt
        }
        if ($LASTEXITCODE -ne 0) { throw 'Could not install pinned build requirements.' }
    }
    $buildOutputDirectory = Join-Path $project "build\NetFusion-v$appVersion-$([Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Force -Path $buildOutputDirectory | Out-Null
    $environmentCheck = @'
import importlib.metadata as metadata
import json, platform, struct, sys, sysconfig
from pathlib import Path
from packaging.requirements import Requirement
assert sys.platform == 'win32' and struct.calcsize('P') == 8 and sysconfig.get_platform() == 'win-amd64' and platform.python_implementation() == 'CPython', 'Windows AMD64 CPython is required'
assert sys.version_info[:2] == (3, 14), 'CPython 3.14.x is required'
versions = {}
for filename in ('requirements.txt', 'requirements-build.txt', 'requirements-dev.txt'):
    for line in Path(filename).read_text(encoding='utf-8').splitlines():
        line = line.split('#', 1)[0].strip()
        if not line or line.startswith('-r '):
            continue
        requirement = Requirement(line)
        if requirement.marker and not requirement.marker.evaluate():
            continue
        actual = metadata.version(requirement.name)
        assert actual in requirement.specifier, f'{requirement.name}: installed {actual}, required {requirement.specifier}'
        versions[requirement.name] = actual
print(json.dumps({'python': platform.python_version(), 'architecture': platform.machine(), 'packages': versions}, indent=2))
'@
    $environmentCheckPath = Join-Path $buildOutputDirectory 'environment_check.py'
    Set-Content -LiteralPath $environmentCheckPath -Value $environmentCheck -Encoding utf8
    $environmentReceipt = & $python $environmentCheckPath
    if ($LASTEXITCODE -ne 0) { throw 'The selected environment does not match the pinned requirements. Nothing was installed in existing-environment mode.' }
    $environment = ($environmentReceipt -join "`n") | ConvertFrom-Json
    if ($environment.python -ne '3.14.8') {
        Write-Warning "Existing CPython $($environment.python): supported 3.14.x override, not the reproducible 3.14.8 default."
    }
    Write-Host "Using CPython $($environment.python) x64 with verified package pins."
    $appOutputDirectory = Join-Path $OutputDirectory 'NetFusion'
    $appExecutable = Join-Path $appOutputDirectory 'NetFusion.exe'
    $portablePath = Join-Path $OutputDirectory "NetFusion-$appVersion-x64.exe"
    $installerPath = Join-Path $OutputDirectory "NetFusion-$appVersion-Setup-x64.exe"
    New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
    Set-Content -LiteralPath (Join-Path $OutputDirectory 'build-environment.json') -Value ($environmentReceipt -join "`n") -Encoding utf8
    & $python -m pytest tests -q --basetemp (Join-Path $buildOutputDirectory 'pytest')
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; no release EXE was built.' }

    # Keep unrelated native tool DLLs (for example, Conda or Poppler ICU)
    # off PyInstaller's analysis PATH so they cannot be copied into the app.
    $originalPath = $env:PATH
    $pythonBase = & $python -c "import sys; print(sys.base_prefix)"
    $pythonBin = Split-Path -Parent $python
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine the Python base directory.' }
    $packageArguments = @('--project-root', $project, '--output-directory', $OutputDirectory)
    foreach ($source in $AdditionalSourceFiles) { $packageArguments += @('--project-file', $source) }
    try {
        $env:PATH = "$pythonBin;$pythonBase;$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem"
        & $python .\tools\build_icon.py
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the Windows application icon.' }
        & $python .\tools\package_release.py @packageArguments
        if ($LASTEXITCODE -ne 0) { throw 'Could not verify and package corresponding sources.' }
        & $python -m PyInstaller --noconfirm --clean --distpath $OutputDirectory `
            --workpath $buildOutputDirectory (Join-Path $project 'NetFusion.spec')
        if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
    } finally {
        $env:PATH = $originalPath
    }
    foreach ($artifact in @($appExecutable, $portablePath)) {
        if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) { throw "Build artifact is missing: $artifact" }
    }

    # Inspect the onefile archive without starting NetFusion or loading Wintun.
    $artifactCheck = @'
import hashlib, importlib.util, sys
from pathlib import Path
from PyInstaller.archive.readers import CArchiveReader
project, app, portable = map(Path, sys.argv[1:4])
spec = importlib.util.spec_from_file_location('release', project / 'tools/package_release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
files = release.runtime_bundle_files(project)
archive = CArchiveReader(str(portable))
entries = {name.replace('\\', '/'): name for name in archive.toc}
assert not any(name.startswith('runtime/sources/') for name in entries), 'Vendor sources must be separate from the EXE'
assert not (app / '_internal/runtime/sources').exists(), 'Vendor sources must be separate from the installed app'
assert archive.extract(entries['VERSION']) == (project / 'VERSION').read_bytes(), 'Portable VERSION mismatch'
for name, original in files.items():
    expected = hashlib.sha256(original.read_bytes()).digest()
    installed = app / '_internal/runtime' / name
    assert hashlib.sha256(installed.read_bytes()).digest() == expected, f'Installed runtime changed: {name}'
    assert hashlib.sha256(archive.extract(entries['runtime/' + name])).digest() == expected, f'Portable runtime changed: {name}'
print(f'Verified {len(files)} immutable runtime assets in both onedir and onefile artifacts.')
'@
    $artifactCheckPath = Join-Path $buildOutputDirectory 'artifact_check.py'
    Set-Content -LiteralPath $artifactCheckPath -Value $artifactCheck -Encoding utf8
    & $python $artifactCheckPath $project $appOutputDirectory $portablePath
    if ($LASTEXITCODE -ne 0) { throw 'Bundled runtime verification failed.' }

    $unexpectedIcu = Join-Path $appOutputDirectory "_internal\icuuc.dll"
    if (Test-Path -LiteralPath $unexpectedIcu) {
        throw "Unexpected ICU DLL was bundled from the build environment. Check the isolated build PATH before distributing."
    }

    # Signing is opt-in. The certificate must be trusted by the intended
    # Windows devices; a self-signed certificate does not solve public SAC.
    $signThumbprint = [string]$env:NETFUSION_SIGN_CERT_THUMBPRINT
    if ($signThumbprint -and $signThumbprint -cnotmatch '^[0-9a-fA-F]{40}$') {
        throw 'NETFUSION_SIGN_CERT_THUMBPRINT must be exactly 40 hexadecimal characters; no value was normalized.'
    }
    $signToolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if (-not $signToolCommand) {
        $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $sdkRoot) {
            $signToolPath = Get-ChildItem -LiteralPath $sdkRoot -Filter signtool.exe -Recurse |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
        }
    } else {
        $signToolPath = $signToolCommand.Source
    }
    if ($signThumbprint) {
        $certificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $signThumbprint | Select-Object -First 1
        if (-not $certificate -or -not $certificate.HasPrivateKey) {
            throw "NETFUSION_SIGN_CERT_THUMBPRINT must identify a certificate with a private key in CurrentUser\My."
        }
        if (-not $signToolPath) {
            throw "signtool.exe was not found. Install the Windows SDK or add signtool.exe to PATH."
        }
        # Only our two entry-point EXEs are signed. Never recursively sign Qt,
        # Python, sing-box.exe, or wintun.dll; upstream pins remain immutable.
        foreach ($file in @($appExecutable, $portablePath)) {
            & $signToolPath sign /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 `
                /s My /sha1 $signThumbprint $file
            if ($LASTEXITCODE -ne 0) { throw "Signing failed for $file." }
            & $signToolPath verify /pa /all $file
            if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $file." }
        }
        Write-Host 'Signed and verified the NetFusion installed and portable entry points.'
    } else {
        Write-Warning "Unsigned build: Smart App Control may block the app. Set NETFUSION_SIGN_CERT_THUMBPRINT to a publicly trusted code-signing certificate thumbprint before public distribution."
    }

    & $python $artifactCheckPath $project $appOutputDirectory $portablePath
    if ($LASTEXITCODE -ne 0) { throw 'Post-signing immutable runtime verification failed.' }
    & $compilerPath "/DAppVersion=$appVersion" "/DAppBuildDir=$appOutputDirectory" "/O$OutputDirectory" .\installer\NetFusion.iss
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
        throw 'Installer compilation failed or did not create the expected versioned installer.'
    }
    if ($signThumbprint) {
        & $signToolPath sign /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 `
            /s My /sha1 $signThumbprint $installerPath
        if ($LASTEXITCODE -ne 0) { throw "Installer signing failed." }
        & $signToolPath verify /pa /all $installerPath
        if ($LASTEXITCODE -ne 0) { throw "Installer signature verification failed." }
    }
    $sourcePath = Join-Path $OutputDirectory "NetFusion-$appVersion-source.zip"
    $releaseCheck = @'
import hashlib, json, sys, zipfile
from pathlib import Path
project, source = map(Path, sys.argv[1:3])
with zipfile.ZipFile(source) as archive:
    metadata = json.loads(archive.read(f'{source.stem}/RELEASE_SOURCE_MANIFEST.json'))
for name, record in metadata['files'].items():
    data = (project / name).read_bytes()
    assert len(data) == record['size'] and hashlib.sha256(data).hexdigest() == record['sha256'], f'Source changed during build: {name}. Discard the incomplete release and rebuild to a fresh directory.'
print(f'Verified {len(metadata["files"])} corresponding-source files still match the release snapshot.')
'@
    $releaseCheckPath = Join-Path $buildOutputDirectory 'release_check.py'
    Set-Content -LiteralPath $releaseCheckPath -Value $releaseCheck -Encoding utf8
    & $python $releaseCheckPath $project $sourcePath
    if ($LASTEXITCODE -ne 0) { throw 'Corresponding sources changed during the build.' }
    $checksums = foreach ($file in @($appExecutable, $portablePath, $installerPath, $sourcePath)) {
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $relative = $file.Substring($OutputDirectory.Length + 1).Replace('\', '/')
        "$hash  $relative"
    }
    Set-Content -LiteralPath (Join-Path $OutputDirectory 'SHA256SUMS.txt') -Value $checksums -Encoding ascii
    $releaseNotes = @"
NetFusion $appVersion Windows x64 release

Installed app: NetFusion/NetFusion.exe (use the complete onedir folder).
Installer: NetFusion-$appVersion-Setup-x64.exe (English, per-user installation).
Standalone portable: NetFusion-$appVersion-x64.exe (no Python installation needed).
Corresponding source: NetFusion-$appVersion-source.zip.
Publish the source ZIP and its SHA256 file alongside BOTH downloadable EXEs,
at the same download location. Keep runtime licenses/notices in every bundle.
The source ZIP contains NetFusion sources/build scripts and all acquired
sing-box source/dependency archives with exact SHA-256 metadata. Read
runtime/SOURCE_COMPLIANCE.md inside that ZIP and review distribution obligations.

Signing is opt-in; this script does not create/install a certificate or change
Smart App Control. A valid code signature alone does not guarantee reputation
or trust on recipient machines. Vendor runtime binaries are never re-signed.
The script builds artifacts only; it does not install or start NetFusion,
activate TUN, or change routes, DNS, registry settings, or security policy.
"@
    Set-Content -LiteralPath (Join-Path $OutputDirectory 'RELEASE_NOTES.txt') -Value $releaseNotes -Encoding utf8
    Write-Host "Onedir app created: $appExecutable"
    Write-Host "Portable created: $portablePath"
    Write-Host "Installer created: $installerPath"
    Write-Host "Corresponding source created: $sourcePath"
} finally {
    Pop-Location
}
