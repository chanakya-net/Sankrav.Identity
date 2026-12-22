"""Two test operators who register a product in the test Identity, through the same Admin API that people use."""
import base64
import hashlib
import hmac
import http.cookiejar
import json
import struct
import time
import urllib.error
import urllib.request
import uuid

from common import RehearsalError, local_trust, wait

GRANTS = dict(approve='applications.approve', verify='applications.validate', publish='applications.publish',
              test='applications.validate', activate='applications.publish')
REASON = 'Product rehearsal'


def intent(*fields):
    return hashlib.sha256(''.join(f'{len(f)}:{f}' for f in fields).encode()).hexdigest().upper()


def one_time_code(secret, step):
    digest = hmac.digest(base64.b32decode(secret), struct.pack('>Q', step), hashlib.sha1)
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


class Operator:
    def __init__(self, root, login, address):
        self.name, self.password, self.secret = (root / 'admin' / login).read_text().splitlines()[:3]
        self.base, self.trust, self.step = address + '/admin/v1', local_trust(root), 0
        self.sign_in()

    def sign_in(self):
        """Start a new session. Admin ends one after 15 minutes without use."""
        self.http = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.trust),
                                                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ''
        self.csrf = self.call('GET', '/session/start')['csrf']
        body = dict(name=self.name, password=self.password, code=self.code())
        self.csrf = self.call('POST', '/session/login', body)['csrf']

    def code(self):
        # Admin accepts each code once.
        while int(time.time()) // 30 <= self.step:
            time.sleep(1)
        self.step = int(time.time()) // 30
        return one_time_code(self.secret, self.step)

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.base + path, method=method, data=None if body is None else json.dumps(body).encode())
        request.add_header('Content-Type', 'application/json')
        if method != 'GET':
            request.add_header('X-CSRF', self.csrf)
        try:
            with self.http.open(request, timeout=20) as response:
                text = response.read()
                return json.loads(text) if text else None
        except urllib.error.HTTPError as error:
            raise RehearsalError(f'The test Admin refused {method} {path.split("/")[1]} ({error.code}).') from None

    def prove(self, grant, operation, value):
        body = dict(password=self.password, code=self.code(), grant=grant, operationId=operation, intent=value)
        self.csrf = self.call('POST', '/session/step-up', body)['csrf']


def add_server(owner, reviewer, server):
    operation = str(uuid.uuid4())
    names = ('workload', 'owner', 'publicOrigin', 'receiverOrigin', 'certificate')
    owner.prove('applications.manage', operation, intent('servers', 'request', *(server[n] for n in names), ''))
    owner.call('POST', '/servers', dict(server, operationId=operation, action='request', version=''))

    def checked():
        requests = reviewer.call('GET', '/servers')['requests']
        return next((r for r in requests if r['id'] == operation and r['check'] == 'ready'), None)

    found = wait('the server checks', checked, 180)
    decision, evidence = str(uuid.uuid4()), 'product-rehearsal'
    addresses = {name: found[name] for name in ('publicAddresses', 'approvedAddresses', 'originIps')}
    value = intent('server-review', operation, 'approve', evidence, ','.join(found['publicAddresses']),
                   ','.join(found['approvedAddresses']), *found['originIps'])
    reviewer.prove('applications.approve', decision, value)
    reviewer.call('POST', f'/servers/{operation}/decision', dict(addresses, operationId=decision, action='approve', evidence=evidence))

    def decided():
        status = reviewer.call('GET', '/servers/decisions/' + decision)['status']
        return status if status != 'pending' else None

    if wait('the server approval', decided) != 'approved':
        raise RehearsalError('The test server was not approved.')


def register(owner, reviewer, server, client, wanted, bootstrap):
    """Register the wanted settings. The test copy asks for a report too, which bootstrap sends to it."""
    setup = str(uuid.uuid4())
    owner.call('POST', '/application-setups', dict(operationId=setup, newProduct=True, product='', clientId='', sourceRevision=None))
    draft = owner.call('GET', '/application-setups/' + setup)
    fields = dict(draft['fields'], product=wanted['product'], clientId=client, displayName='Product rehearsal',
                  workload=server['workload'], publicOrigin=server['publicOrigin'], receiver=server['receiverOrigin'],
                  callbackPath=wanted['callback'], logoutPath=wanted['logout'], eventPath=wanted['events'],
                  backchannelPath=wanted['backchannel'], profile='profile' in wanted['scopes'], email='email' in wanted['scopes'],
                  **{n: wanted[n] for n in ('sharedDevice', 'invitations', 'invitationDays', 'boundEnrollment',
                                            'signInAfterSetup', 'eventConfirmation')})
    owner.call('PATCH', '/application-setups/' + setup,
               dict(operationId=str(uuid.uuid4()), version=draft['version'], step=6, fields=fields))
    saved = owner.call('GET', '/application-setups/' + setup)
    directory = owner.call('GET', '/application-setups')['directory']
    target = next(d for d in directory if d['workload'] == server['workload'])
    owner.call('POST', f'/application-setups/{setup}/submit',
               dict(operationId=str(uuid.uuid4()), version=saved['version'], destinationVersion=target['version'], reason=REASON))
    review = reviewer.call('GET', '/application-setups/' + setup)['review']['decision']
    for action, grant in GRANTS.items():
        operation = str(uuid.uuid4())
        reviewer.prove(grant, operation, intent('publishing', review['id'], action, review['digest'], REASON))
        reviewer.call('POST', f'/registration-drafts/{review["id"]}/{action}',
                      dict(operationId=operation, digest=review['digest'], reason=REASON))
        if action == 'test':
            bootstrap(review['digest'])
        if action != 'approve':
            finish(reviewer, action, operation)


def finish(reviewer, action, operation):
    def ended():
        result = reviewer.call('GET', '/application-operations/' + operation)
        return result if result['status'] not in ('queued', 'running') else None

    if wait(f'the test registration ({action})', ended, 180)['status'] != 'completed':
        raise RehearsalError(f'The test registration failed at "{action}".')


def end_session(operator, subject):
    """End a customer's session centrally, as an operator would after a lost device."""
    base = f'/users/{subject}/sessions'
    session = next((s for s in operator.call('GET', base)['items'] if s['clients']), None)
    if session is None:
        raise RehearsalError('The product left no session to end.')
    operation, reason = str(uuid.uuid4()), 'reported_lost_device'
    target = f'{base}/{session["sessionRef"]}'
    review = operator.call('POST', target + '/review', dict(operationId=operation, reason=reason))
    operator.prove('sessions.revoke', operation, review['intent'])
    operator.call('POST', target + '/revoke', dict(operationId=operation, reason=reason, expectedVersion=review['view']['version'],
                                                   reviewRef=review['reviewRef']))
    return operation
