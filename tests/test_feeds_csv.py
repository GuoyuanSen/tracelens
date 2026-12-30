import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from scripts.prepare_feed import convert
from tracelens import feeds
from tracelens.tdp import AppError

HEADER = '外部键,observed,asset_id,org_id,org_name,person_id,person_name,ignored'
ROW = 'CI-10,1704067200,asset-10,D01,Finance,001,Reviewer,omit-this-cell'


class EnterpriseExport(unittest.TestCase):
    def test_mapping_and_scope(self):
        result = convert('lab-cmdb', 'cmdb', (HEADER+'\n'+ROW).encode(), ['key=外部键'], True)
        self.assertNotIn('omit-this-cell',result)
        self.assertEqual(json.loads(result)['records'][0]['person_id'],'001')
        with self.assertRaises(AppError):
            feeds._file(dict(source='lab-cmdb',kind='cmdb',content=result),False)

    def test_reject_bad_batches(self):
        for header,row in [(HEADER,ROW+',extra'), (HEADER,ROW.replace('1704067200','9000000000')),
                           (HEADER+',asset_id',ROW+',other'),(HEADER,('\n'.join([ROW]*101)))]:
            with self.assertRaises(ValueError):
                convert('lab-cmdb','cmdb',(header+'\n'+row).encode(),['key=外部键'],True)

    def test_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp)/'records.csv'
            target = Path(tmp)/'records.json'
            source.write_text(HEADER+'\n'+ROW,encoding='utf-8')
            args = [sys.executable,'-IB',str(Path(__file__).resolve().parents[1]/'scripts/prepare_feed.py'),
                    'cmdb','lab-cmdb',str(source),str(target),'--mode','demo','--map','key=外部键']
            subprocess.run(args,check=True,capture_output=True)
            original = target.read_bytes()
            self.assertTrue(subprocess.run(args,capture_output=True).returncode)
            self.assertEqual(target.read_bytes(),original)
