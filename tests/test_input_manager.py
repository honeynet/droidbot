import unittest
from unittest.mock import Mock, patch

from droidbot.input_manager import InputManager
from droidbot.input_policy import POLICY_MANUAL


class InputManagerManualPolicyTest(unittest.TestCase):
    def test_manual_policy_starts_app_and_saves_current_state(self):
        manager = InputManager.__new__(InputManager)
        manager.policy_name = POLICY_MANUAL
        manager.random_input = False
        manager.logger = Mock()
        manager.enabled = True
        manager.device = Mock()
        manager.app = Mock()
        manager.event_count = 1
        manager.monkey = None
        state = manager.device.get_current_state.return_value

        manager.policy = manager.get_input_policy(manager.device, manager.app, None)
        self.assertIsNone(manager.policy)

        with patch("builtins.input", side_effect=["", "q"]):
            manager.start()

        manager.device.start_app.assert_called_once_with(manager.app)
        state.save2dir.assert_called_once_with()
        self.assertFalse(manager.enabled)


if __name__ == "__main__":
    unittest.main()
