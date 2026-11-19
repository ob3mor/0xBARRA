import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys
import xml.etree.ElementTree as ET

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


@unittest.skipUnless(os.name == 'nt' and shutil.which('powershell.exe'), 'Native Windows PowerShell required')
class AppControlCandidateTests(unittest.TestCase):
    def test_configci_compiles_a_separate_audit_candidate_without_overwriting_files(self):
        template = Path(os.environ['WINDIR']) / 'schemas/CodeIntegrity/ExamplePolicies/DefaultWindows_Audit.xml'
        if not template.is_file():
            self.skipTest('Windows App Control audit example unavailable')
        namespace = {'ci': 'urn:schemas-microsoft-com:sipolicy'}
        template_bytes = template.read_bytes()
        template_id = ET.fromstring(template_bytes).findtext('ci:PolicyID', namespaces=namespace)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'audit candidate'
            command = ['powershell.exe', '-NoProfile', '-NonInteractive', '-File',
                       str(ROOT / 'windows/policies/New-AppControlAuditCandidate.ps1'),
                       '-OutputDirectory', str(output)]
            first = subprocess.run(command, capture_output=True, timeout=45)
            self.assertEqual(first.returncode, 0, first.stderr.decode(errors='replace'))
            self.assertIn(b'AUDIT_CANDIDATE_ONLY', first.stdout)

            xml = output / 'app-control-audit.xml'
            binary = output / 'app-control-audit.cip'
            policy = ET.parse(xml).getroot()
            policy_id = policy.findtext('ci:PolicyID', namespaces=namespace)
            options = {option.text for option in policy.findall('ci:Rules/ci:Rule/ci:Option', namespace)}
            self.assertTrue({'Enabled:Audit Mode', 'Enabled:UMCI', 'Disabled:Script Enforcement'} <= options)
            self.assertNotIn('Enabled:Dynamic Code Security', options)
            self.assertIsNotNone(policy_id)
            self.assertNotEqual(policy_id, template_id)
            self.assertEqual(policy_id, policy.findtext('ci:BasePolicyID', namespaces=namespace))

            compiled_bytes = binary.read_bytes()
            xml_bytes = xml.read_bytes()
            self.assertTrue(compiled_bytes)
            self.assertIn(hashlib.sha256(compiled_bytes).hexdigest().upper().encode(), first.stdout)
            repeated = subprocess.run(command, capture_output=True, timeout=45)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(xml.read_bytes(), xml_bytes)
            self.assertEqual(binary.read_bytes(), compiled_bytes)
            self.assertEqual(template.read_bytes(), template_bytes)
