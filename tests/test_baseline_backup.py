import os
import unittest
from unittest.mock import patch, Mock
from app import app
import baseline_backup as bb

ENV={'QD_BACKUP_STAFF_KEY':'s'*32,'QD_BACKUP_WEBHOOK_SECRET':'w'*48,
     'QD_BACKUP_WEBHOOK_URL':'https://script.google.com/macros/s/example/exec'}
META={'id':'12345678-1234-4321-8123-123456789abc','client':'Test Practice','purpose':'Editor 2.0 migration'}
URL='https://example.com/'
RESULT={'url':URL,'coverage':[{'url':URL,'status':'Assessed'}],'pages':[],'findings':[],'generated_at':'2026-12-09T00:00:00Z'}

class BackupTests(unittest.TestCase):
    @patch.dict(os.environ,ENV)
    def test_token_and_restore_format(self):
        token=bb.issue_token(bb.project_metadata(META),URL,RESULT)
        p=bb.serializer().loads(token)['project']
        self.assertEqual(p['snapshots'],[RESULT])
        self.assertEqual(p['site'],URL)
        self.assertNotIn('secret',p)
        self.assertTrue(bb.authorised('s'*32))
        self.assertFalse(bb.authorised('wrong'))
        with self.assertRaises(ValueError): bb.deliver(token+'tampered')

    @patch.dict(os.environ,ENV)
    @patch('baseline_backup.requests.post')
    def test_provider_receipt(self,post):
        post.return_value=Mock(status_code=200)
        post.return_value.json.return_value={'email':'sent','drive':'saved'}
        self.assertEqual(bb.deliver(bb.issue_token(META,URL,RESULT)),{'email':'sent','drive':'saved'})
        self.assertEqual(post.call_args.kwargs['json']['backup']['version'],1)
        self.assertFalse(post.call_args.kwargs['allow_redirects'])

    @patch.dict(os.environ,ENV)
    @patch('baseline_backup.requests.get')
    @patch('baseline_backup.requests.post')
    def test_safe_redirect(self,post,get):
        post.return_value=Mock(status_code=302,headers={'Location':'https://other.example/'})
        self.assertEqual(bb.deliver(bb.issue_token(META,URL,RESULT)),{'email':'unknown','drive':'unknown'})
        get.assert_not_called()

    @patch.dict(os.environ,ENV)
    def test_tracker_cannot_request_backup_without_key(self):
        with app.test_client() as client:
            response=client.post('/api/tracker/audit',json={'url':URL,'baseline_backup':META},environ_base={'REMOTE_ADDR':'198.51.100.10'})
            self.assertEqual(response.status_code,403)

    @patch.dict(os.environ,ENV)
    @patch('app.inspect',return_value=RESULT.copy())
    def test_baseline_issues_token_only_for_staff(self,inspect):
        with patch.dict(os.environ,{'PAGESPEED_API_KEY':''}):
            with app.test_client() as client:
                response=client.post('/api/tracker/audit',json={'url':URL,'baseline_backup':META},headers={'X-QD-Staff-Key':'s'*32},environ_base={'REMOTE_ADDR':'198.51.100.11'})
                self.assertEqual(response.status_code,200)
                self.assertIn('backup_token',response.json)
                self.assertEqual(bb.serializer().loads(response.json['backup_token'])['project']['snapshots'][0],RESULT)

    @patch.dict(os.environ,ENV)
    def test_reject_sensitive_urls(self):
        with self.assertRaises(ValueError): bb.issue_token(META,URL+'?token=123',RESULT)

if __name__=='__main__':
    unittest.main()
