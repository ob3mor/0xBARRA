import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys

ROOT = Path(__file__).resolve().parents[1]


class NativeRuntimeGuardTests(unittest.TestCase):
    def test_native_elastic_harness_refuses_self_hosted_before_download_or_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            env=dict(os.environ,GITHUB_ACTIONS='true',RUNNER_ENVIRONMENT='self-hosted',RUNNER_TEMP=directory)
            result=subprocess.run([sys.executable,str(ROOT/'scripts/windows_direct_lab.py')],env=env,capture_output=True,timeout=20)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(list(Path(directory).iterdir()),[])


@unittest.skipUnless(os.name == 'nt' and shutil.which('powershell.exe'), 'Native Windows PowerShell required')
class MutationGuardTests(unittest.TestCase):
    def test_policy_scripts_refuse_primary_or_self_hosted_execution_before_writes(self):
        for script in ('windows/logging/Invoke-TelemetryLab.ps1', 'windows/policies/Invoke-PolicyLab.ps1'):
            with tempfile.TemporaryDirectory() as directory:
                destination = Path(directory) / 'must-not-exist'
                env = dict(os.environ, GITHUB_ACTIONS='true', RUNNER_ENVIRONMENT='self-hosted', RUNNER_OS='Windows')
                result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(ROOT/script),
                                         '-ConfirmIsolatedLab', '-OutputDirectory', str(destination)],
                                        env=env, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(destination.exists(), 'A rejected policy invocation must not create baseline/output directories')
