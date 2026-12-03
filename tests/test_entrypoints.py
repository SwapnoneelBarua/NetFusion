from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class EntryPointTests(unittest.TestCase):
    def test_startup_recovers_legacy_and_guardian_journals(self):
        from unittest.mock import Mock, call, patch
        sys.path.insert(0, str(ROOT / "src"))
        import main
        self.assertTrue(hasattr(main, "recover_startup_proxy"), "Guardian next-launch recovery is not wired into startup")
        settings = Mock(); dedicated = Mock()
        with patch("main.proxy_recovery_settings", return_value=dedicated), patch("main.recover_pending_system_proxy", side_effect=[(True, "legacy recovered"), (True, "guardian recovered")]) as recover:
            ok, message = main.recover_startup_proxy(settings)
        self.assertTrue(ok)
        self.assertIn("legacy recovered", message)
        self.assertIn("guardian recovered", message)
        self.assertEqual(recover.call_args_list, [call(settings), call(dedicated)])
        with patch("main.proxy_recovery_settings") as dedicated_factory, patch("main.recover_pending_system_proxy", return_value=(False, "legacy recovery failed")):
            self.assertEqual(main.recover_startup_proxy(settings), (False, "legacy recovery failed"))
            dedicated_factory.assert_not_called()


    @unittest.skipUnless(sys.platform == "win32", "Windows guardian entrypoint")
    def test_guardian_dispatch_is_headless_and_precedes_qt_imports(self):
        source = r'''
import builtins, json, runpy, sys
from pathlib import Path
main = Path(sys.argv[1])
sys.path.insert(0, str(main.parent))
original_import = builtins.__import__
def checked_import(name, *args, **kwargs):
    if name.startswith('PySide6'):
        raise AssertionError('Guardian CLI attempted to import Qt')
    return original_import(name, *args, **kwargs)
builtins.__import__ = checked_import
sys.argv = [str(main), '--proxy-guardian', '--parent-handle', '0', '--parent-pid', '1', '--cancel-handle', '0', '--ready-handle', '0', '--record-path', sys.argv[2], '--lease-token', 'b' * 32]
try:
    runpy.run_path(str(main), run_name='__main__')
except SystemExit as exc:
    print(json.dumps({'exit_code': exc.code, 'qt_imported': any(name.startswith('PySide6') for name in sys.modules)}))
else:
    raise AssertionError('Guardian CLI did not exit')
'''
        record = Path(os.environ["TMPDIR"]) / "netfusion-unused-guardian-entry.lease"
        result = subprocess.run([sys.executable, "-c", source, str(ROOT / "src" / "main.py"), str(record)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["exit_code"], 2)  # Deliberately invalid process handle; no lease was touched.
        self.assertFalse(data["qt_imported"])


if __name__ == "__main__":
    unittest.main()
