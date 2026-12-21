import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import local_platform as platform
import maintenance


class LocalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = platform.Installation(self.root, 'sankrav-identity')

    def test_no_directory_credential_for_browser(self):
        admin = self.root / 'admin'
        admin.mkdir(mode=0o700)
        config = admin / 'runtime.json'
        config.write_text('{"ConnectionStrings":{"IdentityDb":"existing"}}')
        def configure():
            platform.run('python3','scripts/dev/local-custody.py',admin,'configure')
        configure()
        first = config.read_bytes()
        configure()
        self.assertEqual(first,config.read_bytes())
        connections = json.loads(first)['ConnectionStrings']
        self.assertEqual(connections['IdentityDb'],'existing')
        self.assertNotEqual(connections['CaseCustodyDb'],connections['OperatorEnrollmentDb'])
        self.assertNotIn('directory.key',str(connections))
        self.assertEqual((admin/'custodian-login.txt').stat().st_mode & 0o777,0o600)
        self.assertIn(b'cases.attest',platform.run('python3','scripts/dev/local-custody.py',admin,'bootstrap'))
        (admin/'identity_enrollment').write_text('wrong')
        with self.assertRaises(subprocess.CalledProcessError):
            configure()

    def test_target_mismatch_and_guarded_actions(self):
        self.app.env.write_text('GUIDED_COUNT=1\n')
        with self.assertRaises(ValueError):
            platform.Installation(self.root,'production')
        with self.assertRaises(ValueError):
            self.app.issue_server('one','team','accounts.sankrav.test','two.sankrav.test')
        with self.assertRaises(ValueError):
            self.app.issue_server('../bad','Team','api.sankrav.test','ev.sankrav.test')
        with self.assertRaises(ValueError):
            self.app.rotate_service('account-mfa-v1')
        with self.assertRaises(ValueError):
            platform.generate('Signing','bad/key')
        with self.assertRaises(ValueError):
            self.app.retire('backend','example','ticket')
        with patch.object(platform,'run',return_value=b''):
            with self.assertRaises(ValueError):
                self.app.verify_target()

    def test_deployment_kit_contains_public_metadata_only_in_summary(self):
        (self.root/'compose.env').write_text('GUIDED_ISSUER=https://accounts.sankrav.test:8443\n')
        platform.run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',self.root/'ca-key.pem',
                     '-out',self.root/'ca.pem','-subj','/CN=test','-days','60')
        folder = self.app.issue_server('inventory-local','Inventory','inventory.sankrav.test','events.sankrav.test')
        summary = json.loads((folder/'server.json').read_bytes())
        self.assertNotIn("PRIVATE KEY",str(summary))
        self.assertEqual(len(summary['certificate']),64)
        self.assertEqual(folder.stat().st_mode & 0o777,0o700)
        self.assertEqual(len(list(folder.glob('*.key'))),3)

    def test_no_active_key_overwrite_and_public_export(self):
        with patch.object(self.app,'store') as store:
            key = self.app.add_key('Events','delivery-test')
            self.assertEqual(key['kid'],'delivery-test')
            self.assertEqual(set(key),{'kid','kty','use','alg','n','e'})
            self.assertEqual(store.call_args.args[:2],('worker','identity--event-key--delivery-test'))
            self.assertEqual(store.call_args.kwargs,{})
            self.assertEqual(self.app.add_key('Data protection','dp-test'),None)
            self.assertEqual(len(base64.b64decode(store.call_args.args[2])),32)

    def test_rotation_rolls_back_configuration_if_service_is_unhealthy(self):
        before = b'GUIDED_ACTIVE_DP_ID=before\n'
        self.app.env.write_bytes(before)
        with patch.object(platform,'run',return_value=b'host'),patch.object(self.app,'compose',
                side_effect=[RuntimeError('unhealthy'),b'ok']) as compose:
            with patch.object(self.app,'services',return_value=['first','second']), self.assertRaises(RuntimeError):
                self.app.activate('Data protection','candidate')
            self.assertEqual(self.app.env.read_bytes(),before)
            self.assertEqual(compose.call_count,2)
            for call in compose.call_args_list:
                self.assertIn('identity-host=2', call.args)

    def test_lab_preserves_both_replicas_and_uses_deployed_image(self):
        self.app.env.write_text("GUIDED_COUNT=2\n")
        with patch.object(platform,'run',return_value=(("a"*64+"\n"+"b"*64+"\n").encode())) as call:
            self.assertEqual(len(self.app.services('host')),2)
            self.assertIn('label=com.docker.compose.oneoff=False',call.call_args.args)
        volume = self.app.project+'_identity_host_secrets'
        mount = json.dumps([dict(Name=volume,Destination='/host-secrets')]).encode()
        image = 'sha256:'+'a'*64
        with patch.object(self.app,'services',side_effect=[['h1','h2'],['sim']]),patch.object(platform,'run',
                side_effect=[mount,mount,image.encode(),b'']) as call:
            self.app.store('host','identity--signing-key--example','dummy')
            self.assertIn(image,call.call_args.args)
            self.assertNotIn('dummy',call.call_args.args)

    def test_checkpoint_checks_latest_trusted_history(self):
        with patch.object(self.app,'query',return_value='1 '+'a'*64+' 0\n') as source:
            path,count=self.app.verify_audit('p'*32,None)
            self.assertEqual(count,1)
            self.app.verify_audit('p'*32,json.loads(path.read_bytes()))
            source.return_value='1 '+'b'*64+' 0\n'
            with self.assertRaises(ValueError):
                self.app.verify_audit('p'*32,json.loads(path.read_bytes()))


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        import http.client
        import threading
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/'index.html').write_text('<identity-admin ngCspNonce="__CSP_NONCE__"></identity-admin>')
        self.app=platform.Installation(self.root, 'guided-local')
        self.session=maintenance.Session(self.app,self.root)
        self.server=maintenance.Console(self.session)
        self.addCleanup(self.server.server_close)
        t=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':0.01})
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(self.server.shutdown)
        self.client=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=4)
        self.addCleanup(self.client.close)

    def post(self,token,body,**headers):
        common={'Authorization':'Bearer '+token,'Origin':'http://'+self.server.address,'Content-Type':'application/json'}
        self.client.request('POST','/maintenance',json.dumps(body),common|headers)
        result=self.client.getresponse()
        return result.status,json.loads(result.read())

    def test_browser_origin_and_single_use_session(self):
        self.client.request('GET','/')
        reply=self.client.getresponse()
        page=reply.read()
        self.assertIn(b'data-maintenance',page)
        self.assertNotIn(b'__CSP_NONCE__',page)
        token=self.session.launch
        self.assertNotIn(token.encode(),page)
        body={'action':'inventory'}
        self.assertEqual(403,self.post(token,body,Origin='https://example.test')[0])
        self.assertEqual(403,self.post(token,body,Host='example.test')[0])
        self.assertEqual(401,self.post('bad',body)[0])
        status,listing=self.post(token,body)
        self.assertEqual(200,status)
        self.assertTrue(listing['operations'])
        self.assertNotEqual(token,listing['session'])
        self.assertEqual(401,self.post(token,body)[0])
        self.assertEqual(200,self.post(listing['session'],dict(action='exit'))[0])
        self.assertEqual(401,self.post(listing['session'],body)[0])

    def test_confirmation_allowlist_replay_and_secret_redaction(self):
        token=self.post(self.session.launch,dict(action='inventory'))[1]['session']
        request=dict(action='backup',operationId='df359a2e-8371-4098-aed0-aebbefc4e242',
                     fields=dict(database='p'*20,databaseAgain='p'*20),confirmed=False)
        with patch.object(maintenance,'perform',side_effect=RuntimeError('sensitive string')) as execute:
            self.assertEqual(400,self.post(token,request)[0])
            request['confirmed']=True
            self.assertEqual(400,self.post(token,dict(request,action='shell'))[0])
            self.assertEqual(400,self.post(token,dict(request,fields=dict(request['fields'],path='/tmp')))[0])
            status,body=self.post(token,request)
            self.assertEqual(503,status)
            self.assertNotIn('sensitive',str(body))
            self.assertEqual(409,self.post(token,request)[0])
            execute.assert_called_once()

    def test_traversal_remote_access_and_expiry(self):
        self.client.request('GET','/../../credentials.js')
        reply=self.client.getresponse()
        reply.read()
        self.assertEqual(404,reply.status)
        self.session.last-=120
        self.assertEqual(401,self.post(self.session.launch,dict(action='inventory'))[0])
