"""Closed set of local maintenance actions. Request data never supplies commands, file paths or Docker identifiers."""
from datetime import datetime, timezone
import json
import re

from check_observations import evaluate
from local_platform import GENERATE, SERVICE_KEYS, require
import local_rehearsal


def field(name, label, kind='text', help_text='', options=(), optional=False):
    return dict(name=name, label=label, type=kind, help=help_text, options=list(options), optional=optional)


def task(group, name, label, description, *fields, confirm=True):
    return dict(group=group, id=name, label=label, description=description, confirm=confirm, fields=list(fields))


def phrase(name, label):
    return (field(name, label, 'password', 'Choose at least 20 characters. Store it separately.'),
            field(name + 'Again', 'Repeat ' + label.lower(), 'password'))


DATABASE = phrase('database', 'Database backup passphrase')
KEY_ID = field('key', 'Key ID', help_text='Use up to 64 letters, digits, underscores or hyphens.')
TASKS = [
    task('Deployment', 'status', 'Deployment status', 'Check the issuer, schema, accounts and pending jobs.', confirm=False),
    task('Deployment', 'schema', 'Verify schema', 'Check the database against the installed release.', confirm=False),
    task('Deployment', 'install', 'Install or upgrade Identity',
         'Build services, migrate the schema, apply grants and start the local stack. Verify a backup before upgrading. '
         'This may interrupt service for several minutes.'),
    task('Deployment', 'retire', 'Retire a departed replica',
         'Verify the instance was permanently removed from the serving pool. A missed heartbeat alone is insufficient.',
         field('kind','Service','select',options=['host','worker']),
         field('instance','Instance ID','text','Use an instance from the stale observations in Deployment status.'),
         field('evidence','Independent removal record','text','Use an opaque reference without personal details.')),
    task('Keys and servers', 'server', 'Issue local server certificates',
         'Generate separate 30-day workload, web and receiver certificates under your local test CA. '
         'The private deployment kit stays on this computer. Give only the public summary to the operator.',
         field('workload','Server ID',help_text='For example inventory-web-local.'),
         field('team','Owning team'),
         field('public','Public hostname',help_text='For example inventory.sankrav.test. Omit the scheme, port and path.'),
         field('receiver','Private hostname',help_text='For example inventory-events.sankrav.test.')),
    task('Keys and servers','generate','Generate a key version',
         'Create a new key in the appropriate local service store. Keep the old key until rollover is complete.',
         field('purpose','Key purpose','select',options=GENERATE),KEY_ID),
    task('Keys and servers','activate','Activate a staged key',
         'Recreate the local Host using an existing key version. Confirm a recent backup. Encryption changes can '
         'invalidate outstanding authorization codes. Check departed replicas afterwards.',
         field('purpose','Key purpose','select',options=['Data protection','Encryption']),KEY_ID),
    task('Keys and servers','rotate','Rotate a local service credential',
         'This invalidates the previous local service credential. Coordinate with consumers before proceeding. '
         'Application credentials are managed separately by the publisher.',
         field('name','Local service','select',options=SERVICE_KEYS)),
    task('Backup and recovery','backup','Encrypted database backup',
         'Export PostgreSQL with an integrity check. Keep a separate backup of service keys.',*DATABASE),
    task('Backup and recovery','restore','Restore rehearsal',
         'Back up and restore into an isolated temporary database. Verify the Host and Worker using protected key copies. '
         'The live database is never overwritten. Admin and product vaults require separate backups.',
         *DATABASE,*phrase('keys','Service key passphrase')),
    task('Backup and recovery','rollback','Rollback rehearsal',
         'Test forward schema compatibility, readiness rejection and the prior release in an isolated temporary stack. '
         'The live deployment stays unchanged. Allow several minutes.'),
    task('Verification','checkpoint','Verify audit history',
         'Check the latest independently retained checkpoint and create a new one. Retain the new file in immutable storage.',
         field('previous','Latest trusted checkpoint','json'),
         field('key','Independent audit key','password','Use at least 32 random characters from your secure store.')),
    task('Verification','first','First audit checkpoint',
         'Only proceed after independent review of existing history and confirmation that no prior checkpoint exists.',
         field('key','Independent audit key','password','Use at least 32 random characters. Keep it outside Identity.')),
    task('Verification','measure','Evaluate measurements',
         'Compare the latest local collector sample with your approved alert thresholds.',
         field('sample','Collector sample','json'),field('limits','Alarm thresholds','json'),confirm=False),
]


def validate(command):
    action = command['action']
    descriptor = next((item for item in TASKS if item['id'] == action), None)
    require(descriptor and (not descriptor['confirm'] or command.get('confirmed') is True), 'Confirmation required.')
    values = command['fields']
    require(isinstance(values,dict) and set(values) == {f['name'] for f in descriptor['fields']}, 'Unexpected fields.')
    for spec in descriptor['fields']:
        value = values[spec['name']]
        require(isinstance(value,str) and value and '\x00' not in value, 'Missing field')
        if spec['type']=='json':
            require(len(value.encode())<=16384 and isinstance(json.loads(value), dict), 'Invalid JSON object.')
        else:
            require(0 < len(value) <= 256 and not any(ord(c)<32 for c in value), 'Invalid field.')
        if spec['type']=='select':
            require(value in spec['options'], 'Unknown selection.')
    for name in ('database','keys'):
        if name in values:
            require(len(values[name]) >= 20 and values[name] == values[name+'Again'], 'Check the repeated passphrase.')
    if action == 'restore':
        require(values['keys'] != values['database'], 'Use independent database and key passphrases.')
    if action in ('checkpoint','first'):
        require(len(values['key'])>=32, 'Audit key too short.')
    return values


def perform(app, command):
    fields = validate(command)
    action = command['action']
    if action == 'install':
        app.install()
        app.verify_target()
        return dict(message=app.status())
    app.verify_target()
    if action == 'status':
        return dict(message=app.status())
    if action == 'schema':
        app.verify_schema()
        return dict(message='Schema verified.\n'+app.status())
    if action == 'retire':
        app.retire(fields['kind'],fields['instance'],fields['evidence'])
        return dict(message='The directory recorded the departure.')
    if action == 'server':
        folder = app.issue_server(fields['workload'],fields['team'],fields['public'],fields['receiver'])
        return dict(message=f'Private deployment kit saved in {folder}. Install each key pair on its service and configure DNS. '
                    'Share only server.json. Request approval in Servers.', fileName='server.json',
                    download=(folder/'server.json').read_text())
    if action == 'generate':
        public = app.add_key(fields['purpose'], fields['key'])
        if public:
            return dict(message='Register the new event key in Signing keys using this public JSON.',
                        download=json.dumps(public),fileName=fields['key']+'.public.json')
        if fields['purpose']=='Signing':
            return dict(message='Register the ID under Signing keys. Wait for verification and the overlap period before promotion.')
        return dict(message='New version staged. Back up the key store before using Activate a staged key.')
    if action == 'rotate':
        app.rotate_service(fields['name'])
        return dict(message='The local service credential was replaced. Update authorized consumers through secure deployment channels.')
    if action == 'activate':
        app.activate(fields['purpose'],fields['key'])
        return dict(message='The Host is ready with the selected key. Check for departed replicas in Deployment status.')
    if action == 'backup':
        path = local_rehearsal.backup(app.project,app.files,fields['database'])
        return dict(message=f'Encrypted database and integrity file saved in {path.parent}.')
    if action == 'restore':
        local_rehearsal.restore(app.project,app.files,fields['database'],fields['keys'])
        return dict(message='Isolated restore passed. The database backup is in '+str(app.files))
    if action == 'rollback':
        local_rehearsal.rollback(app.project,app.files)
        return dict(message='Isolated rollback rehearsal passed.')
    if action == 'measure':
        alarms = evaluate(json.loads(fields['sample']),'Local',datetime.now(timezone.utc),json.loads(fields['limits']))
        return dict(message='Operational alerts · '+', '.join(alarms) if alarms else 'No thresholds exceeded in this sample.')
    if action in ('checkpoint','first'):
        if action == 'first':
            require(not any(app.files.glob('audit-*.json')), 'A checkpoint already exists. Verify it before advancing.')
        prior = json.loads(fields['previous']) if action == 'checkpoint' else None
        path,count = app.verify_audit(fields['key'],prior)
        return dict(message=f'Checkpoint created for {count} records. Retain a copy in independent immutable storage.',
                    fileName=path.name,download=path.read_text())
    raise ValueError('No operation')
