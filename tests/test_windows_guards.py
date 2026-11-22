import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APPLOCKER_EXAMPLE = ROOT / 'windows/policies/applocker/executable-audit.example.xml'


class AppLockerExampleTests(unittest.TestCase):
    def test_executable_example_starts_in_audit_mode(self):
        policy = ET.parse(APPLOCKER_EXAMPLE).getroot()
        self.assertEqual(policy.tag, 'AppLockerPolicy')
        collections = policy.findall('RuleCollection')
        self.assertEqual([collection.attrib for collection in collections],
                         [{'Type': 'Exe', 'EnforcementMode': 'AuditOnly'}])
        self.assertEqual([rule.get('UserOrGroupSid') for rule in collections[0]
                          if rule.find('Conditions/FilePathCondition').get('Path') == '*'],
                         ['S-1-5-32-544'])

    @unittest.skipUnless(os.name == 'nt' and shutil.which('powershell.exe'), 'Native Windows PowerShell required')
    def test_windows_policy_engine_evaluates_standard_and_recovery_accounts(self):
        command = r"""
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Test-AppLockerPolicy -ErrorAction SilentlyContinue)) { exit 2 }
$system = Join-Path $env:WINDIR 'System32\cmd.exe'
$paths = $system, $env:COMMANDSHIELD_TEST_COPY
$result = [ordered]@{}
foreach ($sid in 'S-1-5-32-545', 'S-1-5-32-544') {
    $result[$sid] = @(Test-AppLockerPolicy -XmlPolicy $env:COMMANDSHIELD_TEST_POLICY -Path $paths -User $sid |
        ForEach-Object { [string]$_.PolicyDecision })
}
$result | ConvertTo-Json -Compress
"""
        with tempfile.TemporaryDirectory(dir=os.environ.get('LOCALAPPDATA')) as directory:
            marker = Path(directory) / 'unapproved-copy.exe'
            shutil.copyfile(Path(os.environ['WINDIR']) / 'System32/cmd.exe', marker)
            env = dict(os.environ, COMMANDSHIELD_TEST_POLICY=str(APPLOCKER_EXAMPLE),
                       COMMANDSHIELD_TEST_COPY=str(marker))
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    env=env, capture_output=True, timeout=40)
            if result.returncode == 2:
                self.skipTest('AppLocker PowerShell module unavailable')
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(json.loads(result.stdout), {
                'S-1-5-32-545': ['Allowed', 'DeniedByDefault'],
                'S-1-5-32-544': ['Allowed', 'Allowed'],
            })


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
        invocations = (
            ('windows/logging/Invoke-TelemetryLab.ps1', []),
            ('windows/policies/Invoke-PolicyLab.ps1', []),
            ('windows/policies/Invoke-PolicyLab.ps1', ['-AppLockerOnly']),
        )
        for script, options in invocations:
            with tempfile.TemporaryDirectory() as directory:
                destination = Path(directory) / 'must-not-exist'
                env = dict(os.environ, GITHUB_ACTIONS='true', RUNNER_ENVIRONMENT='self-hosted', RUNNER_OS='Windows')
                result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(ROOT/script),
                                         '-ConfirmIsolatedLab', '-OutputDirectory', str(destination), *options],
                                        env=env, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(destination.exists(), 'A rejected policy invocation must not create baseline/output directories')
