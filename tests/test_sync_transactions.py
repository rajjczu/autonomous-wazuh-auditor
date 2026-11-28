import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'modules'))
import sandbox_transaction as tx
from auditor_common import canonical,sha

class SyncRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name);self.root=self.base/'ossec';self.stage=self.base/'stage'
        for directory in tx.DIRECTORIES:(self.root/directory).mkdir(parents=True)
        (self.root/'etc/ossec.conf').write_text('<ossec_config><ruleset><decoder_dir>etc/decoders</decoder_dir></ruleset></ossec_config>')
        self.target=self.root/'etc/decoders/local_decoder.xml';self.target.write_text('<decoder name="old"/>')
        shutil.copytree(self.root,self.stage)
        (self.stage/'etc/decoders/local_decoder.xml').write_text('<decoder name="new"/>')
        (self.stage/'ruleset.xml').write_text('<ruleset><decoder_dir>etc/decoders</decoder_dir></ruleset>')
        self.fail_start=False;self.calls=[]
        self.patches=[patch.object(tx,'ROOT',self.root),patch.object(tx,'HOME',self.base/'transactions'),
                      patch.object(tx,'identity',return_value={}),patch.object(tx,'sync_stage',return_value=self.stage),
                      patch.object(tx,'health',return_value=True),patch.object(tx,'command',side_effect=self.command)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.temp.cleanup()
    def command(self,args,timeout=90):
        self.calls.append(args)
        if args[0]=='rsync':
            source=Path(args[-2]);destination=Path(args[-1])
            if '--delete' in args and destination.exists():
                for p in destination.iterdir():
                    if p.is_dir():shutil.rmtree(p)
                    else:p.unlink()
            shutil.copytree(source,destination,dirs_exist_ok=True)
        if args[:2]==['systemctl','start'] and self.fail_start:
            self.fail_start=False;raise RuntimeError('fixture start failure')
    def begin(self):
        before=tx.snapshot()
        tx.dispatch({'op':'begin_sync','id':'txn-sync-fixture001','stage':str(self.stage),'stage_sha256':sha(canonical(tx.snapshot(self.stage)))})
        return before
    def test_uncommitted_sync_recovers_baseline_after_controller_loss(self):
        before=self.begin();result=tx.dispatch({'op':'apply_sync','id':'txn-sync-fixture001'})
        self.assertEqual(result['phase'],'SYNCED_UNCOMMITTED');self.assertIn('new',self.target.read_text())
        tx.dispatch({'op':'recover','force':True})
        self.assertEqual(tx.snapshot(),before)
    def test_committed_sync_is_not_rolled_back_by_watchdog(self):
        self.begin();tx.dispatch({'op':'apply_sync','id':'txn-sync-fixture001'});tx.dispatch({'op':'commit_sync','id':'txn-sync-fixture001'})
        result=tx.dispatch({'op':'recover','force':True})
        self.assertEqual(result['pending'],0);self.assertIn('new',self.target.read_text())
    def test_failed_start_rolls_back_full_sync(self):
        before=self.begin();self.fail_start=True
        with self.assertRaises(RuntimeError):tx.dispatch({'op':'apply_sync','id':'txn-sync-fixture001'})
        self.assertEqual(tx.snapshot(),before);self.assertEqual(tx.state_load('txn-sync-fixture001')['phase'],'RESTORED')
    def test_staging_change_is_rejected_before_service_stop(self):
        before=self.begin();(self.stage/'etc/decoders/local_decoder.xml').write_text('tampered')
        with self.assertRaises(ValueError):tx.dispatch({'op':'apply_sync','id':'txn-sync-fixture001'})
        self.assertFalse(any(c[:2]==['systemctl','stop'] for c in self.calls));self.assertEqual(tx.snapshot(),before)

if __name__=='__main__':unittest.main()
