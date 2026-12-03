"""Read-only inspection and passive smoke checks for an already-built release."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def inspect_release(directory: Path, evidence: Path) -> dict:
    import pefile
    from PyInstaller.archive.readers import CArchiveReader
    sys.path.insert(0, str(ROOT / "tools"))
    from package_release import runtime_bundle_files

    evidence.mkdir(parents=True, exist_ok=False)
    version = (ROOT / "VERSION").read_text().strip()
    paths = {
        "installed_entry": directory / "NetFusion" / "NetFusion.exe",
        "portable": directory / f"NetFusion-{version}-x64.exe",
        "installer": directory / f"NetFusion-{version}-Setup-x64.exe",
        "source": directory / f"NetFusion-{version}-source.zip",
    }
    report = {"version": version, "artifacts": {}, "passive_smokes": []}
    for name, path in paths.items():
        data = path.read_bytes()
        row = {"path": str(path.resolve()), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if path.suffix.lower() == ".exe":
            with pefile.PE(str(path), fast_load=False) as pe:
                row["machine"] = hex(pe.FILE_HEADER.Machine)
                if name != "installer" and pe.FILE_HEADER.Machine != 0x8664:
                    raise RuntimeError(f"Not an AMD64 application executable: {path}")
                # Inno Setup may use an x86 bootstrap executable for an x64-only payload.
                fixed = pe.VS_FIXEDFILEINFO[0]
                actual_version = [fixed.FileVersionMS >> 16, fixed.FileVersionMS & 65535,
                                  fixed.FileVersionLS >> 16, fixed.FileVersionLS & 65535]
                if actual_version != [*(int(part) for part in version.split(".")), 0]:
                    raise RuntimeError(f"PE version mismatch: {path}: {actual_version}")
                row["file_version"] = actual_version
                row["authenticode_directory_present"] = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size)
        report["artifacts"][name] = row
    with zipfile.ZipFile(paths["source"]) as archive:
        prefix = paths["source"].stem + "/"
        metadata = json.loads(archive.read(prefix + "RELEASE_SOURCE_MANIFEST.json"))
        for name, receipt in metadata["files"].items():
            data = archive.read(prefix + name)
            if hashlib.sha256(data).hexdigest() != receipt["sha256"] or len(data) != receipt["size"]:
                raise RuntimeError(f"Source companion corruption: {name}")
            if (ROOT / name).read_bytes() != data:
                raise RuntimeError(f"Source companion no longer matches working source: {name}")
        report["source_companion_files"] = len(metadata["files"])
    immutable = runtime_bundle_files(ROOT)
    archive = CArchiveReader(str(paths["portable"]))
    entries = {name.replace("\\", "/"): name for name in archive.toc}
    if any(name.startswith("runtime/sources/") for name in entries):
        raise RuntimeError("Vendor source archives leaked into portable executable")
    for name, original in immutable.items():
        expected = original.read_bytes()
        if (directory / "NetFusion" / "_internal" / "runtime" / name).read_bytes() != expected:
            raise RuntimeError(f"Installed immutable runtime mismatch: {name}")
        if archive.extract(entries["runtime/" + name]) != expected:
            raise RuntimeError(f"Portable immutable runtime mismatch: {name}")
    report["immutable_runtime_files_verified"] = len(immutable)
    for name in ("installed_entry", "portable"):
        output = evidence / (name + "-smoke.json")
        screenshot = evidence / (name + "-smoke.png")
        environment = {**os.environ, "QT_QPA_PLATFORM": "windows"}
        completed = subprocess.run([str(paths[name]), "--smoke-test", "--smoke-output", str(output),
                                    "--smoke-screenshot", str(screenshot)],
                                   capture_output=True, timeout=60, env=environment)
        if completed.returncode != 0 or not output.is_file():
            raise RuntimeError(f"Packaged Qt smoke failed: {name}: {completed.returncode}: {completed.stderr!r}")
        smoke = json.loads(output.read_text(encoding="utf-8"))
        if not smoke["verified"] or smoke["version"] != version or smoke["qt_platform"] != "windows":
            raise RuntimeError(f"Invalid packaged Qt smoke report: {name}: {smoke}")
        report["passive_smokes"].append({"artifact": name, **smoke})
    (evidence / "release-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-directory", type=Path, required=True)
    parser.add_argument("--evidence-directory", type=Path, required=True)
    arguments = parser.parse_args()
    inspect_release(arguments.release_directory, arguments.evidence_directory)
