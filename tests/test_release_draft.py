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

    def test_packages_survive_timestamp_changes(self):
        from scripts.package import entry
        import time
        from unittest.mock import patch
        def build(now):
            target = io.BytesIO()
            with patch.object(time, 'time', return_value=now), ZipFile(target, 'w') as z:
                z.writestr(entry('start.command', True), b'start')
                z.writestr(entry('README.md'), b'text')
            return target.getvalue()
        a, b = build(1750000000), build(1790000000)
        self.assertEqual(a, b)
        with ZipFile(io.BytesIO(a)) as z:
            self.assertTrue((z.getinfo('start.command').external_attr >> 16) & 0o100)
            self.assertFalse((z.getinfo('README.md').external_attr >> 16) & 0o100)

    def test_no_release_list_readback_or_publication_after_create(self):
        from unittest.mock import patch
        from scripts import release_draft as module
        import json
        import os
        release = {}
        uploaded = []
        tag = 'v2.2.2'
        commit = 'a'*40
        records = [dict(name='TraceLens-'+k, expired=False, id=i) for i, k in
                   enumerate(('Windows-x64','macOS-arm64','macOS-x64'), 1)]
        def api(path):
            if path.endswith('/artifacts'):
                return {'artifacts': records}
            if path.startswith('releases?'):
                return []  # Simulate a stale listing after draft creation.
            self.assertEqual(path,'releases/19')
            return dict(release, assets=uploaded)
        def command(cmd, **kwargs):
            if cmd[0]=='git':
                return commit.encode()
            self.assertEqual(cmd[:4], ['gh','api','--method','POST'])
            release.update(json.loads(kwargs['input']), id=19)
            return json.dumps(release).encode()
        def cli(*args):
            if args[0]=='api':
                return b'fake'
            self.assertEqual(args[:3], ('release','upload',tag))
            p=args[3]
            uploaded.append(dict(name=p.name, state='uploaded', size=p.stat().st_size, digest=digest(p.read_bytes())))
        def upload(draft, package):
            self.assertEqual(draft['id'], 19)
            cli('release', 'upload', tag, package)
        with tempfile.TemporaryDirectory() as directory:
            old=os.getcwd()
            try:
                os.chdir(directory)
                Path('tracelens').mkdir()
                Path('docs').mkdir()
                Path('dist').mkdir()
                Path('tracelens/__init__.py').write_text("__version__ = '2.2.2'")
                Path('docs/release-notes.md').write_text('# TraceLens v2.2.2 · Test\n\nNotes')
                names=release_names(tag)
                Path('README.md').write_text('\n'.join('/releases/download/'+tag+'/'+n for n in names.values()))
                for kind in ('Local','Team'):
                    name=names[kind]
                    with ZipFile(Path('dist')/name,'w') as z:
                        for src in ['tracelens/__init__.py','README.md','docs/release-notes.md']:
                            z.write(src, Path(name).stem+'/'+src)
                        if kind=='Team':
                            z.writestr(Path(name).stem+'/compose.yaml', b'team')
                with patch.dict(os.environ,GITHUB_SHA=commit,RELEASE_TAG=tag), \
                     patch.object(module,'api',api), patch.object(module,'gh',cli), patch.object(module,'upload',upload), \
                     patch.object(module,'revision'), patch.object(module,'checks',return_value={'Desktop installers':42}), \
                     patch.object(module,'installer',return_value=b'installer'), patch.object(module.time,'sleep'), \
                     patch.object(module.subprocess,'check_output',side_effect=command):
                    with patch('builtins.print'):
                        module.prepare()
            finally:
                os.chdir(old)
        self.assertTrue(release['draft'])
        self.assertEqual(len(uploaded),5)
