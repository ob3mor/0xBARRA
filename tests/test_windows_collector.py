"""Regression tests for optional-channel probing in scripts/windows_collector.py."""
import unittest
from unittest.mock import patch

from scripts.windows_collector import CHANNELS, OPTIONAL_CHANNELS, available_channels


class OptionalChannelTests(unittest.TestCase):
    def test_powershell_core_is_optional_not_required(self):
        self.assertIn('PowerShellCore/Operational', OPTIONAL_CHANNELS)
        self.assertNotIn('PowerShellCore/Operational', CHANNELS)

    def test_optional_channel_included_when_present(self):
        with patch('scripts.windows_collector.subprocess.run') as probe:
            probe.return_value.returncode = 0
            self.assertEqual(available_channels(OPTIONAL_CHANNELS), ['PowerShellCore/Operational'])

    def test_optional_channel_skipped_when_absent(self):
        with patch('scripts.windows_collector.subprocess.run') as probe:
            probe.return_value.returncode = 1
            self.assertEqual(available_channels(OPTIONAL_CHANNELS), [])
