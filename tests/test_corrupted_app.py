import sys
import types
import unittest
from unittest.mock import MagicMock, patch


def _ensure_optional_test_deps():
    """Provide minimal stubs for runtime modules absent in bare test envs."""
    if "pkg_resources" not in sys.modules:
        try:
            import pkg_resources  # noqa: F401
        except ImportError:
            pr = types.ModuleType("pkg_resources")
            pr.resource_filename = lambda pkg, path: path
            sys.modules["pkg_resources"] = pr


def _install_fake_apk_module(apk_factory):
    """Install a minimal fake androguard.core.apk module for unit testing."""
    _ensure_optional_test_deps()
    androguard_mod = types.ModuleType("androguard")
    core_mod = types.ModuleType("androguard.core")
    apk_mod = types.ModuleType("androguard.core.apk")
    apk_mod.APK = apk_factory
    sys.modules["androguard"] = androguard_mod
    sys.modules["androguard.core"] = core_mod
    sys.modules["androguard.core.apk"] = apk_mod
    sys.modules.pop("androguard.core.bytecodes", None)
    sys.modules.pop("androguard.core.bytecodes.apk", None)


class TestCorruptedAppHandling(unittest.TestCase):
    def setUp(self):
        _ensure_optional_test_deps()
        self._saved_modules = {
            k: sys.modules.get(k)
            for k in (
                "androguard",
                "androguard.core",
                "androguard.core.apk",
                "androguard.core.bytecodes",
                "androguard.core.bytecodes.apk",
            )
        }

    def tearDown(self):
        for k, v in self._saved_modules.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def test_app_raises_on_corrupted_apk_parse_error(self):
        def broken_apk(_path):
            raise RuntimeError("Malformed AndroidManifest.xml")

        _install_fake_apk_module(broken_apk)
        from droidbot.app import App

        with patch("droidbot.app.App.get_hashes", return_value=["deadbeef"]):
            with self.assertRaises(ValueError):
                App("corrupted.apk")

    def test_app_raises_on_invalid_apk_flag(self):
        fake_apk = MagicMock()
        fake_apk.is_valid_APK.return_value = False
        _install_fake_apk_module(lambda _path: fake_apk)
        from droidbot.app import App

        with self.assertRaises(ValueError):
            App("invalid.apk")

    def test_app_raises_on_missing_package_name(self):
        fake_apk = MagicMock()
        fake_apk.is_valid_APK.return_value = True
        fake_apk.get_package.return_value = None
        _install_fake_apk_module(lambda _path: fake_apk)
        from droidbot.app import App

        with self.assertRaises(ValueError):
            App("nopkg.apk")

    def test_app_handles_none_receivers_gracefully(self):
        fake_apk = MagicMock()
        fake_apk.is_valid_APK.return_value = True
        fake_apk.get_package.return_value = "com.example.app"
        fake_apk.get_app_name.return_value = "Example"
        fake_apk.get_main_activity.return_value = ".MainActivity"
        fake_apk.get_permissions.return_value = None
        fake_apk.get_activities.return_value = None
        fake_apk.get_receivers.return_value = None
        _install_fake_apk_module(lambda _path: fake_apk)
        from droidbot.app import App

        with patch("droidbot.app.App.get_hashes", return_value=["abc"]):
            app = App("valid_minimal.apk")
        self.assertEqual(app.get_package_name(), "com.example.app")
        self.assertEqual(app.possible_broadcasts, set())

    def test_install_app_aborts_when_adb_install_fails(self):
        from droidbot.device import Device

        device = Device.__new__(Device)
        device.serial = "emulator-5554"
        device.connected = True
        device.grant_perm = False
        device.logger = MagicMock()
        device.adb = MagicMock()
        device.adb.get_installed_apps.return_value = {}

        app = MagicMock(spec=__import__("droidbot.app", fromlist=["App"]).App)
        app.app_path = "corrupted.apk"
        app.get_package_name.return_value = "com.example.corrupted"

        proc = MagicMock()
        proc.poll.return_value = 1
        proc.communicate.return_value = (
            b"adb: failed to install corrupted.apk: Failure [INSTALL_PARSE_FAILED_MANIFEST_MALFORMED]",
            b"",
        )

        with patch("droidbot.device.subprocess.Popen", return_value=proc):
            with self.assertRaises(RuntimeError):
                device.install_app(app, timeout=10)

    def test_install_app_aborts_when_adb_outputs_failure_with_zero_exit(self):
        from droidbot.device import Device

        device = Device.__new__(Device)
        device.serial = "emulator-5554"
        device.connected = True
        device.grant_perm = False
        device.logger = MagicMock()
        device.adb = MagicMock()
        device.adb.get_installed_apps.return_value = {}

        app = MagicMock(spec=__import__("droidbot.app", fromlist=["App"]).App)
        app.app_path = "corrupted.apk"
        app.get_package_name.return_value = "com.example.corrupted"

        proc = MagicMock()
        proc.poll.return_value = 0
        proc.communicate.return_value = (
            b"Failure [INSTALL_PARSE_FAILED_MANIFEST_MALFORMED]",
            b"",
        )

        with patch("droidbot.device.subprocess.Popen", return_value=proc):
            with self.assertRaises(RuntimeError):
                device.install_app(app, timeout=10)

    def test_install_app_succeeds_once_installed(self):
        from droidbot.device import Device

        device = Device.__new__(Device)
        device.serial = "emulator-5554"
        device.connected = True
        device.grant_perm = False
        device.output_dir = None
        device.logger = MagicMock()
        device.adb = MagicMock()
        device.adb.get_installed_apps.side_effect = [
            {},
            {},
            {"com.example.ok": "/data/app/ok.apk"},
        ]

        app = MagicMock(spec=__import__("droidbot.app", fromlist=["App"]).App)
        app.app_path = "ok.apk"
        app.get_package_name.return_value = "com.example.ok"
        app.get_main_activity.return_value = ".MainActivity"

        install_p = MagicMock()
        install_p.poll.return_value = 0
        install_p.communicate.return_value = (b"Success", b"")

        dumpsys_p = MagicMock()
        dumpsys_p.stdout.readline.side_effect = [b""]

        with patch(
            "droidbot.device.subprocess.Popen", side_effect=[install_p, dumpsys_p]
        ), patch("droidbot.device.time.sleep"):
            device.install_app(app, timeout=10)
        self.assertEqual(dumpsys_p.stdout.readline.call_count, 1)

    def test_install_app_aborts_on_timeout(self):
        from droidbot.device import Device

        device = Device.__new__(Device)
        device.serial = "emulator-5554"
        device.connected = True
        device.grant_perm = False
        device.logger = MagicMock()
        device.adb = MagicMock()
        device.adb.get_installed_apps.return_value = {}

        app = MagicMock(spec=__import__("droidbot.app", fromlist=["App"]).App)
        app.app_path = "hung.apk"
        app.get_package_name.return_value = "com.example.hung"

        proc = MagicMock()
        proc.poll.return_value = None

        with patch("droidbot.device.subprocess.Popen", return_value=proc), patch(
            "droidbot.device.time.sleep"
        ), patch("droidbot.device.time.time", side_effect=[0.0, 200.0]):
            with self.assertRaises(TimeoutError):
                device.install_app(app, timeout=60)
        proc.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
