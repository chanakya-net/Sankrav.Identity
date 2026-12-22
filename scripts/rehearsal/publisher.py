"""Reads waiting final checks from a Publisher and sends it the report."""
from http.client import HTTPException, HTTPSConnection
import json
import re
from urllib.parse import urlsplit

from common import RehearsalError

# Everything a product can depend on. Addresses, names and the owner differ between the live and the test registration.
OPTIONS = ('invitations', 'invitationDays', 'boundEnrollment', 'signInAfterSetup', 'eventConfirmation')


def settings(candidate):
    app = candidate['registration']
    if len(app['redirectUris']) != 1 or len(app['logoutUris']) != 1:
        raise RehearsalError('Only applications with one web address can be tested.')
    return dict(product=app['product'], callback=urlsplit(app['redirectUris'][0]).path, logout=urlsplit(app['logoutUris'][0]).path,
                events=urlsplit(app['eventEndpointUri']).path, backchannel=urlsplit(app['backchannelLogoutUri']).path,
                scopes=sorted(app['scopes']), sharedDevice=app['sharedDeviceDefault'], **{name: candidate[name] for name in OPTIONS})


class Publisher:
    def __init__(self, address, context):
        url = urlsplit(address)
        if url.scheme != 'https' or not url.hostname or url.path not in ('', '/') or url.query or url.username:
            raise RehearsalError('Publisher needs a plain https:// address.')
        self.host, self.port, self.context = url.hostname, url.port or 443, context

    def _call(self, method, path, body=None):
        connection = HTTPSConnection(self.host, self.port, context=self.context, timeout=20)
        try:
            data = None if body is None else json.dumps(body)
            connection.request(method, path, data, {'Content-Type': 'application/json'})
            response = connection.getresponse()
            return response.status, response.read()
        except (OSError, HTTPException) as error:
            raise RehearsalError(f'Cannot reach Publisher ({type(error).__name__}).') from None
        finally:
            connection.close()

    def waiting(self, product, digest=None):
        status, body = self._call('GET', '/rehearsals')
        if status == 401:
            raise RehearsalError('Publisher does not accept this certificate.')
        if status != 200:
            raise RehearsalError(f'Publisher answered {status}.')
        items = [i for i in json.loads(body) if i['candidate']['registration']['product'] == product]
        return next((i for i in items if digest in (None, i['digest'])), None)

    def report(self, item, issuer, evidence, results):
        if not re.fullmatch('[a-zA-Z0-9._-]{4,100}', evidence):
            raise RehearsalError('Invalid evidence reference.')
        body = dict(digest=item['digest'], issuer=issuer, evidence=evidence, results=results)
        status, _ = self._call('POST', '/rehearsals/' + item['operation'], body)
        if status != 204:
            raise RehearsalError(f'Publisher refused the report ({status}). Run the final checks again.')
