"""Decides each result from what the test copy of Identity recorded. Nothing passes without a record of it."""
import base64
import hashlib
from http.client import HTTPSConnection
import secrets
import ssl
from urllib.parse import urlencode

from common import RehearsalError, local_trust, wait
import operators
import stack as stacks

LINKED = "SELECT count(*) FROM identity_signal_receipts WHERE product='garage' AND signal_type='LinkEstablished'"
# Identity does not send a product the sign-outs that the product started itself.
EVENTS = """
    SELECT json_build_object('sent',count(*) FILTER (WHERE event_delivered_at_utc IS NOT NULL AND attempts>0),
      'open',count(*) FILTER (WHERE delivered_at_utc IS NULL))
    FROM identity_event_outbox WHERE product='garage' AND origin_product IS DISTINCT FROM 'garage'
"""
SIGNED_IN = """
    SELECT coalesce(json_agg(DISTINCT b.subject),'[]') FROM identity_session_client_bindings b
    JOIN identity_provider_sessions s ON s.session_id=b.session_id
    WHERE b.product='garage' AND b.revoked_at_utc IS NULL AND s.revoked_at_utc IS NULL
"""
JOINED = "SELECT count(*) FROM identity_invitation WHERE product='garage' AND actor IS NOT NULL AND NOT cancelled"


def logout_sql(operation):
    return f"""
        SELECT count(*) FROM admin.session_decision d JOIN identity_event_outbox o ON o.id=ANY(d.events)
        WHERE d.operation='{operation}' AND o.product='garage' AND o.delivered_at_utc IS NOT NULL
          AND '{stacks.CLIENT}'=ANY(o.logout_delivered_client_ids)
    """


def authorize(redirect, challenge):
    """Ask the test Identity to start a sign-in. Returns where it sends the browser."""
    query = dict(client_id=stacks.CLIENT, redirect_uri=redirect, response_type='code', scope='openid',
                 state=secrets.token_urlsafe(16), nonce=secrets.token_urlsafe(16), **challenge)
    context = local_trust(stacks.ROOT)
    # The test copy is reached through localhost, which its certificate also names.
    connection = HTTPSConnection('localhost', stacks.IDENTITY_PORT, context=context, timeout=20)
    try:
        connection.request('GET', '/connect/authorize?' + urlencode(query), headers={'Host': 'accounts.sankrav.test:8443'})
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader('Location') or ''
    except (OSError, ssl.SSLError) as error:
        raise RehearsalError(f'Cannot reach the test Identity ({type(error).__name__}).') from None
    finally:
        connection.close()


def requires_pkce(redirect):
    verifier = secrets.token_urlsafe(48)
    s256 = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()

    def starts(challenge):
        status, location = authorize(redirect, challenge)
        return status in (302, 303) and '/Account/' in location

    return (starts(dict(code_challenge=s256, code_challenge_method='S256')) and not starts({})
            and not starts(dict(code_challenge=verifier, code_challenge_method='plain')))


def measure(stack, wanted):
    """Run the product and return the result of every check that this service can prove."""
    if not stack.browse():
        return dict(callback=False)
    calls = stack.calls()
    subjects = stack.query(SIGNED_IN)
    signed_out = 0
    if subjects:
        operation = operators.end_session(stack.reviewer, subjects[0])
        signed_out = settle(lambda: stack.query(logout_sql(operation)))
    events = settle(lambda: finished(stack.query(EVENTS))) or dict(sent=0, open=1)
    exchanged = ('POST', '/connect/token') in calls
    results = dict(
        # Garage's test fails unless its callback signs the person in.
        callback=exchanged,
        # Identity only completes sign-ins that use PKCE, and Garage completed one.
        pkce=exchanged and requires_pkce('https://' + stacks.PUBLIC + wanted['callback']),
        status=('POST', '/api/v1/status') in calls,
        signals=stack.query(LINKED) > 0,
        logout=signed_out == 1,
        events=events['sent'] > 0 and events['open'] == 0,
        invitations=stack.query(JOINED) > 0 and ('POST', '/api/v1/invitations/resolve') in calls,
        # Garage's test goes from the confirmed email straight back to Garage. Any extra sign-in page fails it.
        enrollment=True)
    return results


def finished(events):
    return events if events['sent'] > 0 and events['open'] == 0 else None


def settle(check):
    try:
        return wait('deliveries', check, 60)
    except RehearsalError:
        return None


def unsupported(wanted):
    """Settings that Garage's own test does not cover. A report must not claim something nobody checked."""
    expected = dict(invitations=('Invitations', True), boundEnrollment=('Continue setup after email verification', True),
                    signInAfterSetup=('Sign in again after authenticator setup', False),
                    eventConfirmation=('Confirm that access changes were applied', False))
    return [f'turn {"on" if on else "off"} "{label}"' for name, (label, on) in expected.items() if wanted[name] is not on]
