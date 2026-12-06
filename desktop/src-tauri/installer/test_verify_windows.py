import io
import json
from pathlib import Path
import unittest
import zipfile

from verify_windows import validate_payload, verify_binary


APP_FILES = ["vdpi-desktop.exe", "vdpi.exe", "uninstall.exe"]
WINTUN_FILES = ["wintun.dll", "WINTUN-LICENSE.txt"]
SETUP_FILES = APP_FILES + WINTUN_FILES


def listing(*paths):
    return "\n\n".join(f"Path = {path}\nSize = 1024" for path in paths)


class InstallerHookTests(unittest.TestCase):
    def test_uninstall_requests_orderly_close_before_runtime_cleanup(self):
        hook = (Path(__file__).parent / "hooks.nsh").read_text(encoding="utf-8")
        self.assertIn("RmShutdown(p R0, i 0, p 0)", hook)
        self.assertLess(hook.index("RmShutdown("), hook.index("--internal-windows-setup-cleanup"))

    def test_setup_config_wires_preinstall_and_preuninstall_hooks(self):
        directory = Path(__file__).parent
        config = json.loads((directory / "windows.json").read_text(encoding="utf-8"))
        nsis = config["bundle"]["windows"]["nsis"]
        self.assertIn("installerHooks", nsis)
        hook = (directory.parent / nsis["installerHooks"]).read_text(encoding="utf-8")
        self.assertIn("!macro NSIS_HOOK_PREINSTALL", hook)
        self.assertIn("!macro NSIS_HOOK_PREUNINSTALL", hook)

    def test_setup_config_bundles_wintun_next_to_engine(self):
        config = json.loads((Path(__file__).parent / "windows.json").read_text(encoding="utf-8"))
        resources = config["bundle"]["resources"]
        self.assertEqual(resources.get("target/windows-installer/vdpi.exe"), "vdpi.exe")
        self.assertEqual(resources.get("target/windows-installer/wintun.dll"), "wintun.dll")
        self.assertEqual(
            resources.get("target/windows-installer/WINTUN-LICENSE.txt"),
            "WINTUN-LICENSE.txt",
        )

    def test_release_workflow_copies_wintun_into_installer_stage(self):
        workflow = (
            Path(__file__).resolve().parents[3] / ".github" / "workflows" / "release.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            'Copy-Item -LiteralPath $env:WINTUN_DLL_PATH -Destination "$stageDir/wintun.dll"',
            workflow,
        )
        self.assertIn(
            'Copy-Item -LiteralPath $env:WINTUN_LICENSE_PATH -Destination "$stageDir/WINTUN-LICENSE.txt"',
            workflow,
        )
        self.assertIn("copies the pinned `wintun.dll` beside the app", workflow)


class InstallerPayloadTests(unittest.TestCase):
    def test_requires_wintun_sidecar_next_to_app_binaries(self):
        with self.assertRaisesRegex(ValueError, "missing.*wintun.dll"):
            validate_payload(listing(*APP_FILES))

    def test_accepts_root_app_binaries_wintun_and_nsis_metadata(self):
        validate_payload(listing(*SETUP_FILES))

    def test_rejects_extra_driver_or_runtime_payload(self):
        for path in ("WinDivert64.sys", "MicrosoftEdgeWebview2Setup.exe"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "unexpected"):
                validate_payload(listing(*SETUP_FILES, path))

    def test_rejects_missing_cli(self):
        with self.assertRaisesRegex(ValueError, "missing.*vdpi.exe"):
            validate_payload(listing("vdpi-desktop.exe", "uninstall.exe", *WINTUN_FILES))

    def test_rejects_cli_in_subdirectory(self):
        with self.assertRaisesRegex(ValueError, "unexpected"):
            validate_payload(listing(*SETUP_FILES, "bin/vdpi.exe"))

    def test_rejects_duplicate_payload_names(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_payload(listing(*SETUP_FILES, "vdpi.exe"))

    def test_rejects_empty_members(self):
        with self.assertRaisesRegex(ValueError, "empty"):
            validate_payload(listing(*SETUP_FILES).replace("Size = 1024", "Size = 0", 1))

    def test_allows_uninstaller_size_to_be_unlisted_by_7zip(self):
        validate_payload(listing(*SETUP_FILES).replace("uninstall.exe\nSize = 1024", "uninstall.exe\nSize = "))

    def test_accepts_unchanged_binary(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as portable:
            portable.writestr("vdpi.exe", b"same binary bytes")
            verify_binary("vdpi.exe", io.BytesIO(b"same binary bytes"), portable)

    def test_rejects_stale_or_substituted_binary(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as portable:
            portable.writestr("vdpi.exe", b"same binary bytes")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_binary("vdpi.exe", io.BytesIO(b"fake binary bytes"), portable)

    def test_verifies_wintun_dll_matches_portable(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as portable:
            portable.writestr("wintun.dll", b"pinned-wintun-bytes")
            verify_binary("wintun.dll", io.BytesIO(b"pinned-wintun-bytes"), portable)

    def test_rejects_stale_or_substituted_wintun_dll(self):
        with zipfile.ZipFile(io.BytesIO(), "w") as portable:
            portable.writestr("wintun.dll", b"pinned-wintun-bytes")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_binary("wintun.dll", io.BytesIO(b"fake-wintun-bytes"), portable)


if __name__ == "__main__":
    unittest.main()
