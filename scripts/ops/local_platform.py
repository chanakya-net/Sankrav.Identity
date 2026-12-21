"""Local Identity maintenance primitives. Only the trusted workstation has Docker access."""
import base64
from datetime import datetime, timezone
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile

from audit_checkpoint import QUERY, checkpoint

REPO = Path(__file__).resolve().parents[2]
PROJECTS = ('guided-local', 'guided-lab', 'sankrav-identity')
SERVICE_KEYS = ('identity--platform-admin--host', 'identity--test-sink--host')
GENERATE = {'Signing': 'signing-key', 'Events': 'event-key', 'Encryption': 'encryption-key', 'Data protection': 'dp-master-key'}
OBSERVERS = """
SELECT kind,instance FROM public.identity_registry_observations o
WHERE observed_at<now()-interval '30 seconds'
AND NOT EXISTS (SELECT 1 FROM public.identity_delivery_observation w
 WHERE w.instance=o.instance AND o.kind='worker' AND w.observed_at>=now()-interval '30 seconds')
ORDER BY kind,instance
"""


def require(valid, message):
    if not valid:
        raise ValueError(message)


def run(*args, data=None, env=None):
    return subprocess.run(args, cwd=REPO, input=data, env=env, capture_output=True, check=True).stdout


def atomic(path, contents):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(contents)
    os.replace(f.name, path)


def private(folder):
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    stat = folder.stat()
    require(not folder.is_symlink() and stat.st_uid == os.getuid() and not stat.st_mode & 0o077, 'Use an owner-only directory.')
    return folder


def reference(value):
    require(re.fullmatch('[a-zA-Z0-9._-]{4,100}', value), 'Use 4–100 letters, digits, dots, hyphens or underscores.')
    return value


def certificate(folder, root, name, client):
    purpose = 'clientAuth' if client else 'serverAuth'
    extensions = f'basicConstraints=critical,CA:FALSE\nextendedKeyUsage={purpose}\n'
    if not client:
        extensions += f'subjectAltName=DNS:{name}\n'
    (folder / 'certificate.ext').write_text(extensions)
    csr = run('openssl', 'req', '-new', '-newkey', 'rsa:3072', '-nodes', '-subj', '/CN=' + name,
              '-keyout', folder / (name + '.key'))
    pem = run('openssl', 'x509', '-req', '-days', '30', '-CA', root / 'ca.pem', '-CAkey', root / 'ca-key.pem',
              '-set_serial', '0x' + secrets.token_hex(16), '-extfile', folder / 'certificate.ext', data=csr)
    (folder / (name + '.pem')).write_bytes(pem)
    run('openssl', 'verify', '-CAfile', root / 'ca.pem', folder / (name + '.pem'))
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest().upper()


def generate(purpose, key_id):
    require(purpose in GENERATE and re.fullmatch('[A-Za-z0-9_-]{1,64}', key_id), 'Invalid key ID')
    jwk = None
    if purpose in ('Signing', 'Events'):
        value = run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072',
                    '-pkeyopt', 'rsa_keygen_pubexp:65537')
        if purpose == 'Events':
            raw = run('openssl', 'rsa', '-modulus', '-noout', data=value).decode().strip().split('=', 1)[1]
            n = base64.urlsafe_b64encode(bytes.fromhex(raw)).decode().rstrip('=')
            jwk = dict(use='sig', kty='RSA', alg='RS256', kid=key_id, n=n, e='AQAB')
        value = value.decode()
    else:
        value = base64.b64encode(secrets.token_bytes(32)).decode()
    return 'identity--' + GENERATE[purpose] + '--' + key_id, value, jwk


# The helper sees only its service volume. No secrets in command arguments or process logs.
STORE = """
import fcntl,json,os,pathlib,sys,tempfile
path=pathlib.Path('/store')/sys.argv[1]
with open('/store/.maintenance.lock','a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX)
    if path.is_symlink() or not path.is_file(): sys.exit(2)
    data=json.loads(path.read_bytes())
    name,value,replace=json.load(sys.stdin)
    if (name in data)!=replace: sys.exit(3)
    data[name]=value
    with tempfile.NamedTemporaryFile(dir='/store',mode='w',delete=False) as out:
        json.dump(data,out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name,path)
"""


class Installation:
    def __init__(self, root, project):
        require(project in PROJECTS, 'Unknown installation')
        self.project = project
        self.root = private(root)
        self.files = private(self.root / 'maintenance')
        self.env = self.root / 'compose.env'

    def configuration(self, field):
        values = re.findall('^GUIDED_' + re.escape(field) + '=(.+)$', self.env.read_text(), re.M)
        require(len(values) == 1, 'Missing or ambiguous installation configuration.')
        return values[0]

    def services(self, name):
        ids = run('docker', 'ps', '-q', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + self.project,
                  '--filter', 'label=com.docker.compose.oneoff=False',
                  '--filter', 'label=com.docker.compose.service=identity-' + name).decode().split()
        count = int(self.configuration('COUNT')) if name in ('host','worker') else 1
        require(count in (1,2) and len(ids) == count and all(re.fullmatch('[a-f0-9]{64}',cid) for cid in ids),
                'Unexpected number of running ' + name + ' services.')
        return sorted(ids)

    def verify_target(self):
        for host in self.services('host'):
            require(run('docker', 'exec', host, 'printenv', 'ASPNETCORE_ENVIRONMENT').strip() == b'Local', 'Local only')
            issuer = run('docker', 'exec', host, 'printenv', 'IdentityPlatform__IssuerUri').decode().strip()
            require(issuer == self.configuration('ISSUER'), 'Issuer mismatch')
        mounted = run('docker', 'exec', self.services('publisher')[0], 'cat', '/trust/ca.pem')
        require(mounted == (self.root / 'ca.pem').read_bytes(), 'Installation trust mismatch.')

    def compose(self, *args):
        return run('docker', 'compose', '--env-file', self.env, '-p', self.project, '-f', 'docker-compose.yml',
                   '-f', 'docker-compose.admin.yml', '-f', 'docker-compose.publishing.yml', '--profile', 'https', *args)

    def install(self):
        env = dict(os.environ)
        env.pop('IDENTITY_GUIDED_INSTALLATION', None)
        if self.project == 'sankrav-identity':
            env['IDENTITY_GUIDED_INSTALLATION'] = str(self.root)
        run('bash', 'scripts/dev/start-publishing.sh', 'lab' if self.project == 'guided-lab' else 'local', env=env)

    def query(self, sql):
        return run('docker', 'exec', '-i', '-e', 'PGOPTIONS=-c default_transaction_read_only=on',
                   self.services('postgres')[0], 'psql', '-XqAt', '-v', 'ON_ERROR_STOP=1',
                   '-U', 'identity_deployer', '-d', 'sankrav_identity', data=sql.strip().rstrip(';').encode() + b';\n').decode()

    def status(self):
        value = self.query("""SELECT max("MigrationId") FROM public."__EFMigrationsHistory";
        SELECT 'Customers '||count(*) FROM public."AspNetUsers";
        SELECT 'Registered clients '||count(*) FROM public.identity_client_registrations;
        SELECT 'Pending server requests '||count(*) FROM admin.server_request
          WHERE approved IS NULL AND withdrawn_at IS NULL AND requested_at>now()-interval '24 hours';
        SELECT 'Publisher jobs awaiting completion '||count(*) FROM identity_application_operations
          WHERE status IN ('queued','running')""")
        stale = self.query(OBSERVERS).strip() or 'None'
        return self.configuration('ISSUER') + '\nSchema ' + value + '\nStale replica observations\n' + stale

    def verify_schema(self):
        self.compose('run', '--rm', '-T', '--no-deps', '--entrypoint', 'dotnet', 'identity-migrate',
                     '/app/Sankrav.Identity.Migrations.dll', 'verify-schema')

    def issue_server(self, workload, owner, public, receiver):
        names = (public, receiver)
        require(re.fullmatch('[a-z0-9][a-z0-9.-]{1,63}', workload) and workload not in names, 'Invalid server ID')
        require(re.fullmatch('[a-zA-Z0-9 ._-]{2,90}', owner), 'Invalid team name')
        require(public != receiver and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.sankrav\.test', n)
                and n not in ('accounts.sankrav.test','accounts-lab.sankrav.test','identity-publisher.sankrav.test',
                              'rehearsal.sankrav.test') for n in names), 'Use distinct product hostnames under sankrav.test.')
        folder = Path(tempfile.mkdtemp(prefix='server-', dir=self.files))
        pin = certificate(folder, self.root, workload, True)
        for host in names:
            certificate(folder, self.root, host, False)
        (folder / 'certificate.ext').unlink()
        (folder / 'ca.pem').write_bytes((self.root / 'ca.pem').read_bytes())
        summary = dict(workload=workload, owner=owner, issuer=self.configuration('ISSUER'),
                       publisher='https://identity-publisher.sankrav.test:8443', certificate=pin,
                       publicOrigin='https://' + public, receiverOrigin='https://' + receiver)
        (folder / 'server.json').write_text(json.dumps(summary, indent=2))
        return folder

    def store(self, role, name, value, replace=False):
        require(role in ('host', 'worker') and (not replace or name in SERVICE_KEYS), 'Invalid key operation')
        volume = self.project + '_identity_' + role + '_secrets'
        for cid in self.services(role):
            mounts = json.loads(run('docker','inspect','--format','{{json .Mounts}}',cid))
            require(any(m.get('Name') == volume and m['Destination'] == '/' + role + '-secrets' for m in mounts),
                    'Unexpected secret store')
        image = run('docker','inspect','--format','{{.Image}}',self.services('sms-sim')[0]).decode().strip()
        require(re.fullmatch('sha256:[a-f0-9]{64}',image), 'Invalid helper image')
        run('docker','run','--rm','-i','--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--user','1654:1654','--pull','never',
            '-v',volume+':/store','--entrypoint','python3',image,'-IBc',STORE,role+'-secrets.json',
            data=json.dumps([name,value,replace]).encode())

    def add_key(self, purpose, key_id):
        name, value, public = generate(purpose, key_id)
        self.store('worker' if purpose == 'Events' else 'host', name, value)
        if public:
            atomic(self.files / (key_id + '.public.json'), json.dumps(public).encode())
        return public

    def activate(self, kind, key_id):
        variables = {'Data protection': 'GUIDED_ACTIVE_DP_ID', 'Encryption': 'GUIDED_ACTIVE_ENCRYPTION_ID'}
        require(kind in variables and re.fullmatch('[A-Za-z0-9_-]{1,64}', key_id), 'Invalid key ID')
        name = 'identity--' + GENERATE[kind] + '--' + key_id
        env_key = variables[kind]
        require(env_key not in os.environ, 'Clear the shell override first.')
        # Check for the existing key without exporting any key material.
        hosts = self.services('host')
        for host in hosts:
            run('docker','exec',host,'grep','-Fq','"' + name + '"','/host-secrets/host-secrets.json')
        restart = ('up','-d','--no-deps','--no-build','--wait','--wait-timeout','90',
                   '--scale','identity-host='+str(len(hosts)),'identity-host')
        before = self.env.read_bytes()
        lines = [line for line in before.decode().splitlines() if not line.startswith(env_key + '=')]
        lines.append(env_key + '=' + key_id)
        atomic(self.env, ('\n'.join(lines)+'\n').encode())
        try:
            self.compose(*restart)
            key = 'SecretStore__Active' + ('DataProtection' if kind == 'Data protection' else 'Encryption') + 'KeyId'
            for host in self.services('host'):
                require(run('docker','exec',host,'printenv',key).decode().strip()==key_id, 'Activation failed.')
        except Exception:
            atomic(self.env, before)
            self.compose(*restart)
            raise

    def rotate_service(self, name):
        require(name in SERVICE_KEYS, 'Invalid credential role')
        self.store('host', name, secrets.token_urlsafe(48), True)

    def retire(self, kind, instance, evidence):
        require(kind in ('host','worker') and re.fullmatch('[a-zA-Z0-9._-]{1,253}', instance), 'Invalid replica')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=self.root/'ca.pem')
        context.load_cert_chain(self.root/'directory.pem',self.root/'directory.key')
        client = HTTPSConnection('127.0.0.1',int(self.configuration('BINDING')),context=context,timeout=12)
        try:
            client.connect()
            pem = (self.root/'tls.pem').read_text()
            require(client.sock.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(pem), 'Certificate mismatch')
            body = dict(kind=kind,instance=instance,evidence=reference(evidence))
            client.request('POST','/directory/retire-replica',json.dumps(body),{'Content-Type':'application/json'})
            require(client.getresponse().status == 204, 'Retirement refused. Recheck the inventory and last observation.')
        finally:
            client.close()

    def verify_audit(self, passphrase, previous):
        prior = previous
        require(not previous or isinstance(prior,dict), 'Invalid checkpoint.')
        rows = self.query(QUERY).splitlines()
        result = checkpoint(rows,self.project,passphrase.encode(),prior)
        path = self.files / ('audit-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f') + '.json')
        atomic(path, json.dumps(result,sort_keys=True).encode())
        return path, result['anchor']['rows']
