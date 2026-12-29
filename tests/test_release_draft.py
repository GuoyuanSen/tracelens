"""Release preparation checks can only read local synthetic archives here."""
import io
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from scripts.release_draft import digest, installer, release_names, verify_assets


class DraftTests(unittest.TestCase):
    def test_artifacts_are_bound_to_the_commit_and_exact_name(self):
        buf = io.BytesIO()
        data = b'MZ' + bytes(1000000)
        name = release_names('v2.2.1')['Windows-x64']
        with ZipFile(buf, 'w') as z:
            z.writestr(name, data)
        raw = buf.getvalue()
        info = dict(workflow_run=dict(head_sha='same'), expired=False, size_in_bytes=len(raw), digest=digest(raw))
        self.assertEqual(installer(info, raw, name, 'same'), data)
        for changed, blob, filename in [(dict(expired=True), raw, name), ({}, raw, 'other'),
                                        ({}, raw[:-1], name), (dict(workflow_run=dict(head_sha='old')), raw, name)]:
            with self.assertRaises(ValueError):
                installer(dict(info, **changed), blob, filename, 'same')

    def test_incomplete_or_mismatched_draft_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root)/'edition.zip'
            file.write_bytes(b'synthetic')
            obj = dict(name=file.name, state='uploaded', size=9, digest=digest(file.read_bytes()))
            self.assertEqual(verify_assets([obj], [file], True), {file.name})
            for items in ([], [obj, obj], [dict(obj, digest='invalid')], [dict(obj, state='starter')]):
                with self.assertRaises(ValueError):
                    verify_assets(items, [file], True)
