param(
    [string]$PythonExecutable,
    [switch]$UseExistingEnvironment,
    [string]$OutputDirectory
)

$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $project
try {
    $appVersion = (Get-Content -LiteralPath (Join-Path $project "VERSION") -Raw).Trim()
    if ($appVersion -notmatch '^\d+\.\d+\.\d+$') {
        throw "VERSION must contain a stable numeric semantic version (for example 1.0.0). Found: $appVersion"
    }

    # The reproducible default uses Python 3.14 and pinned Qt 6.9.3. An
    # explicit existing-environment mode is provided for already tested local
    # environments (for example Python 3.15 / Qt 6.12); it never installs or
    # changes packages in that environment.
    if ($UseExistingEnvironment) {
        if (-not $PythonExecutable) {
            $PythonExecutable = Join-Path $project ".venv\Scripts\python.exe"
        }
        if (-not (Test-Path -LiteralPath $PythonExecutable)) {
            throw "Python executable not found: $PythonExecutable"
        }
        $python = (Resolve-Path -LiteralPath $PythonExecutable).Path
        $pythonVersion = & $python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
        if ($LASTEXITCODE -ne 0) { throw "Could not run the selected Python: $python" }
        $buildCheck = & $python -c "import PySide6, PyInstaller; print(PySide6.__version__, PyInstaller.__version__)"
        if ($LASTEXITCODE -ne 0) {
            throw "The selected Python must already contain PySide6 and PyInstaller. Nothing was installed."
        }
        Write-Host "Using existing Python $($pythonVersion.Trim()) environment with PySide6/PyInstaller $buildCheck."
    } else {
        if ($PythonExecutable) {
            throw "Use -PythonExecutable together with -UseExistingEnvironment; otherwise the pinned Python 3.14 build is used."
        }
        $buildVenv = Join-Path $project ".venv-build314"
        $python = Join-Path $buildVenv "Scripts\python.exe"
        if (-not (Test-Path -LiteralPath $python)) {
            $uv = Get-Command uv -ErrorAction SilentlyContinue
            if ($uv) {
                & $uv.Source venv $buildVenv --python 3.14
            } else {
                & py -3.14 -m venv $buildVenv
            }
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $python)) {
                throw "Python 3.14 is required for the reproducible build. Install Python 3.14 or uv with its Python 3.14 runtime, then rerun this script."
            }
        }
        $pythonVersion = & $python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
        if ($LASTEXITCODE -ne 0 -or $pythonVersion.Trim() -ne "3.14") {
            throw "The default build environment must use Python 3.14; found $pythonVersion. Remove .venv-build314 and rerun this script."
        }
        $uv = Get-Command uv -ErrorAction SilentlyContinue
        if ($uv) {
            & $uv.Source pip install --python $python -r requirements.txt -r requirements-build.txt
        } else {
            & $python -m pip install -r requirements.txt -r requirements-build.txt
        }
        if ($LASTEXITCODE -ne 0) { throw "Could not install build requirements." }
    }

    if (-not $OutputDirectory) { $OutputDirectory = Join-Path $project "dist" }
    if (-not [IO.Path]::IsPathRooted($OutputDirectory)) {
        $OutputDirectory = Join-Path $project $OutputDirectory
    }
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    $appOutputDirectory = Join-Path $OutputDirectory "NetFusion"
    $installerOutputDirectory = Join-Path $OutputDirectory "installer"
    $buildOutputDirectory = Join-Path $project "build\NetFusion-v$appVersion"
    New-Item -ItemType Directory -Force -Path $OutputDirectory, $installerOutputDirectory, $buildOutputDirectory | Out-Null

    # Keep unrelated native tool DLLs (for example, Conda or Poppler ICU)
    # off PyInstaller's analysis PATH so they cannot be copied into the app.
    $originalPath = $env:PATH
    $pythonBase = & $python -c "import sys; print(sys.base_prefix)"
    $pythonBin = Split-Path -Parent $python
    $versionInfoPath = Join-Path $project "tools\version_info.generated.txt"
    $versionParts = $appVersion.Split('.') | ForEach-Object { [int]$_ }
    $fileVersion = "($($versionParts[0]), $($versionParts[1]), $($versionParts[2]), 0)"
    $versionInfo = @"
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=$fileVersion,
    prodvers=$fileVersion,
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'NetFusion'),
        StringStruct('FileDescription', 'NetFusion multi-path proxy'),
        StringStruct('FileVersion', '$appVersion'),
        StringStruct('InternalName', 'NetFusion'),
        StringStruct('OriginalFilename', 'NetFusion.exe'),
        StringStruct('ProductName', 'NetFusion'),
        StringStruct('ProductVersion', '$appVersion')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@
    Set-Content -LiteralPath $versionInfoPath -Value $versionInfo -Encoding utf8
    try {
        $env:PATH = "$pythonBin;$pythonBase;$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem"
        & $python .\tools\build_icon.py
        if ($LASTEXITCODE -ne 0) { throw "Could not build the Windows application icon." }
        & $python -m PyInstaller --noconfirm --clean --windowed --onedir `
            --contents-directory _internal --runtime-hook (Join-Path $project 'src\qt_dll_bootstrap.py') `
            --icon (Join-Path $project 'icon\netfusion.ico') --version-file $versionInfoPath `
            --add-data "$(Join-Path $project 'icon\icon.png');icon" `
            --add-data "$(Join-Path $project 'VERSION');." `
            --name NetFusion --distpath $OutputDirectory --workpath $buildOutputDirectory `
            --specpath $buildOutputDirectory (Join-Path $project 'src\main.py')
    } finally {
        $env:PATH = $originalPath
    }
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }

    $unexpectedIcu = Join-Path $appOutputDirectory "_internal\icuuc.dll"
    if (Test-Path -LiteralPath $unexpectedIcu) {
        throw "Unexpected ICU DLL was bundled from the build environment. Check the isolated build PATH before distributing."
    }

    # Signing is opt-in. The certificate must be trusted by the intended
    # Windows devices; a self-signed certificate does not solve public SAC.
    $signThumbprint = [string]$env:NETFUSION_SIGN_CERT_THUMBPRINT
    $signThumbprint = ($signThumbprint -replace '\s', '').ToUpperInvariant()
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
        $codeFiles = Get-ChildItem -LiteralPath $appOutputDirectory -Recurse -File |
            Where-Object { $_.Extension -in '.exe', '.dll', '.pyd' }
        foreach ($file in $codeFiles) {
            & $signToolPath sign /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 `
                /s My /sha1 $signThumbprint /as $file.FullName
            if ($LASTEXITCODE -ne 0) { throw "Signing failed for $($file.FullName)." }
            & $signToolPath verify /pa /all $file.FullName
            if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $($file.FullName)." }
        }
        Write-Host "Signed and verified $($codeFiles.Count) bundled code files."
    } else {
        Write-Warning "Unsigned build: Smart App Control may block the app. Set NETFUSION_SIGN_CERT_THUMBPRINT to a publicly trusted code-signing certificate thumbprint before public distribution."
    }

    $compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $compiler) {
        $candidates = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
            "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 7\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
        )
        $compilerPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    } else {
        $compilerPath = $compiler.Source
    }
    if (-not $compilerPath) {
        throw "Inno Setup is required. Install it, then rerun this script. Download: https://jrsoftware.org/isdl.php"
    }

    & $compilerPath "/DAppVersion=$appVersion" "/DAppBuildDir=$appOutputDirectory" "/O$installerOutputDirectory" .\installer\NetFusion.iss
    if ($LASTEXITCODE -ne 0) { throw "Installer compilation failed." }
    $installerPath = Join-Path $installerOutputDirectory 'NetFusion-Setup-x64.exe'
    if ($signThumbprint) {
        & $signToolPath sign /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 `
            /s My /sha1 $signThumbprint $installerPath
        if ($LASTEXITCODE -ne 0) { throw "Installer signing failed." }
        & $signToolPath verify /pa /all $installerPath
        if ($LASTEXITCODE -ne 0) { throw "Installer signature verification failed." }
    }
    Write-Host "Installer created: $installerPath"
} finally {
    Pop-Location
}
