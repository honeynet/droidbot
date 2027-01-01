import sys
import types
import unittest
from unittest.mock import MagicMock, patch


def _install_stub_modules():
    """Install minimal stubs for optional runtime modules missing in bare test envs."""
    added = []
    stubs = {}

    if "pkg_resources" not in sys.modules:
        try:
            import pkg_resources  # noqa: F401
        except ImportError:
            pr = types.ModuleType("pkg_resources")
            pr.resource_filename = lambda pkg, path: path
            stubs["pkg_resources"] = pr

    if "networkx" not in sys.modules:
        try:
            import networkx  # noqa: F401
        except ImportError:
            stubs["networkx"] = types.ModuleType("networkx")

    for name, mod in stubs.items():
        sys.modules[name] = mod
        added.append(name)
    return added


class TestDroidBotStop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._added_stubs = _install_stub_modules()
        from droidbot.droidbot import DroidBot

        cls.DroidBot = DroidBot

    @classmethod
    def tearDownClass(cls):
        for name in cls._added_stubs:
            sys.modules.pop(name, None)

    def _make_bare_bot(self):
        bot = self.DroidBot.__new__(self.DroidBot)
        bot.enabled = True
        bot.timer = None
        bot.keep_env = False
        bot.keep_app = False
        bot.env_manager = None
        bot.input_manager = None
        bot.droidbox = None
        bot.device = None
        bot.app = None
        return bot

    def test_stop_handles_uninitialized_attributes(self):
        bot = self._make_bare_bot()
        bot.stop()
        self.assertFalse(bot.enabled)

    def test_stop_handles_missing_app_and_input_manager(self):
        bot = self._make_bare_bot()
        bot.device = MagicMock()
        bot.stop()
        bot.device.disconnect.assert_called_once_with()
        bot.device.tear_down.assert_called_once_with()
        bot.device.uninstall_app.assert_not_called()

    def test_init_app_failure_exits_cleanly_without_attribute_error(self):
        mock_device = MagicMock()
        with patch("droidbot.droidbot.Device", return_value=mock_device), patch(
            "droidbot.droidbot.App", side_effect=ImportError("broken lxml")
        ), self.assertRaises(SystemExit) as ctx:
            self.DroidBot(app_path="dummy.apk")
        self.assertEqual(ctx.exception.code, -1)
        mock_device.disconnect.assert_called_once_with()
        mock_device.tear_down.assert_called_once_with()
        mock_device.uninstall_app.assert_not_called()

    def test_stop_notifies_master_and_uninstalls_when_initialized(self):
        bot = self._make_bare_bot()
        bot.device = MagicMock()
        bot.device.serial = "emulator-5554"
        bot.app = MagicMock()
        bot.input_manager = MagicMock()
        bot.input_manager.policy.master = "http://localhost:9000"

        fake_proxy = MagicMock()
        with patch("xmlrpc.client.ServerProxy", return_value=fake_proxy) as proxy_cls:
            bot.stop()

        bot.device.uninstall_app.assert_called_once_with(bot.app)
        proxy_cls.assert_called_once_with("http://localhost:9000")
        fake_proxy.stop_worker.assert_called_once_with("emulator-5554")


if __name__ == "__main__":
    unittest.main()
