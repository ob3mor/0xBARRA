import hashlib
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]/'tests/evidence/runs'


class ArchivedEvidenceTests(unittest.TestCase):
    def test_retained_artifacts_match_original_manifest_on_this_platform(self):
        manifests=list(ROOT.glob('*/manifest.json'))
        self.assertTrue(manifests,'At least one actual retained execution must exist')
        for manifest in manifests:
            record=json.loads(manifest.read_text(encoding='utf-8-sig'))
            self.assertTrue(record['run_url'].startswith('https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/'))
            for entry in record['artifacts']:
                path=(manifest.parent/entry['path']).resolve()
                self.assertTrue(path.is_relative_to(manifest.parent.resolve()))
                self.assertTrue(entry['redacted'])
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),entry['sha256'],str(path))
