"""Move the Identity Dev apps in Azure to a set of tested images. Used by .github/workflows/deploy.yml.

  azure_release.py check images.json     confirm the images and that Azure is ready for a release
  azure_release.py migrate images.json   run the database migration job with the new image
  azure_release.py apps images.json      switch the apps and jobs to the new images, then check them
  azure_release.py retire images.json    forget the copies of Host and Worker that the release replaced

Workflow logs are public, so Azure's own messages are reduced to their error code.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

GROUP = 'Sankrav-dev-Identity'
SERVER = 'psql-sankrav-identity-dev'
APPS = {'host': 'ca-id-host-dev', 'worker': 'ca-id-worker-dev'}
# Added after the first deployment, so a release skips the ones that are not in Azure yet.
OPTIONAL_APPS = {'admin': 'ca-id-admin-dev', 'publisher': 'ca-id-publisher-dev'}
MIGRATE_JOB = 'caj-id-migrate-dev'
SWITCHES_JOB = 'caj-id-switches-dev'
# The Azure CLI fills in the subscription.
START_JOB = (
    f'https://management.azure.com/subscriptions/{{subscriptionId}}/resourceGroups/{GROUP}/providers/Microsoft.App/jobs/'
    f'{SWITCHES_JOB}/start?api-version=2025-07-01')
IMAGE = r'ghcr\.io/chanakya-net/sankrav-identity-{}@sha256:[0-9a-f]{{64}}'
PAGES = ('/health/ready', '/.well-known/openid-configuration', '/.well-known/jwks', '/.well-known/event-jwks')
POLL_SECONDS = 10
JOB_MINUTES = 35
APP_MINUTES = 10


class ReleaseError(Exception):
    """A problem to show as one plain sentence."""


def az(*arguments):
    result = subprocess.run(
        ['az', *arguments, '--only-show-errors', '--output', 'json'], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        code = re.search(r'\((\w+)\)', result.stderr)
        command = ' '.join(part for part in arguments[:3] if not part.startswith('-'))
        raise ReleaseError(f'"az {command}" failed ({code[1] if code else "no error code"}).')
    return json.loads(result.stdout or 'null')


def read_images(path):
    images = json.loads(path.read_text())['initial_images']
    # Older builds have no image for the optional apps.
    if set(images) - set(OPTIONAL_APPS) != {'host', 'worker', 'migrations'}:
        raise ReleaseError('Expected the host, worker and migrations images, and optionally admin and publisher.')
    for name, image in images.items():
        if not re.fullmatch(IMAGE.format(name), image):
            raise ReleaseError(f'The {name} image is not one of ours pinned by digest.')
    return images


def app_names():
    return az('resource', 'list', '-g', GROUP, '--query', "[?starts_with(type, 'Microsoft.App/')].name")


def check(_):
    state = az('postgres', 'flexible-server', 'show', '-g', GROUP, '-n', SERVER, '--query', 'state')
    if state != 'Ready':
        raise ReleaseError(f'PostgreSQL is "{state}". Start it, then run this again.')
    missing = {*APPS.values(), MIGRATE_JOB, SWITCHES_JOB} - set(app_names())
    if missing:
        raise ReleaseError(f'Not in Azure yet: {", ".join(sorted(missing))}. Finish the first deployment in infra/azure/README.md.')
    print('Images are pinned, PostgreSQL is running, and the apps and jobs exist.')


def migrate(images):
    check(images)
    set_job_image(MIGRATE_JOB, images)
    execution = az('containerapp', 'job', 'start', '-g', GROUP, '-n', MIGRATE_JOB, '--query', 'name')
    print(f'Started migration {execution}.', flush=True)
    wait_for_job(MIGRATE_JOB, execution, 'The migration', 'The apps were not changed.')
    print('The migration succeeded.')


def wait_for_job(job, execution, name, consequence):
    def finished():
        status = az(
            'containerapp', 'job', 'execution', 'show', '-g', GROUP, '-n', job,
            '--job-execution-name', execution, '--query', 'properties.status')
        if status in ('Failed', 'Stopped', 'Degraded'):
            raise ReleaseError(f'{name} ended as "{status}". {consequence}')
        return status == 'Succeeded'

    wait_for(finished, JOB_MINUTES, f'{name} did not finish in time. {consequence}')


def set_job_image(job, images):
    az('containerapp', 'job', 'update', '-g', GROUP, '-n', job, '--image', images['migrations'], '--query', 'name')


def apps(images):
    # An infrastructure change may have put the previous image back on the migration job.
    for job in (MIGRATE_JOB, SWITCHES_JOB):
        set_job_image(job, images)
    for name, app in APPS.items():
        switch(name, app, images[name])
    check_pages()
    existing = app_names()
    for name, app in OPTIONAL_APPS.items():
        if name in images and app in existing:
            switch(name, app, images[name])


def retire(_):
    """Publisher waits for every recorded copy, so the ones that a release replaced must be forgotten."""
    running = []
    for name, app in APPS.items():
        copies = az('containerapp', 'replica', 'list', '-g', GROUP, '-n', app, '--query', '[].name')
        if not copies:
            raise ReleaseError(f'The release is live, but {name} has no running copy.')
        running += copies
    # A start with other arguments replaces the whole container definition, so it repeats the job's own.
    container = az('containerapp', 'job', 'show', '-g', GROUP, '-n', SWITCHES_JOB, '--query', 'properties.template.containers[0]')
    definition = {key: container[key] for key in ('name', 'image', 'env')}
    definition['resources'] = {key: container['resources'][key] for key in ('cpu', 'memory')}
    definition['args'] = ['retire-replicas', *running]
    execution = az(
        'rest', '--method', 'post', '--url', START_JOB, '--body', json.dumps({'containers': [definition]}), '--query', 'name')
    wait_for_job(SWITCHES_JOB, execution, 'Forgetting the old copies', 'The release is live, but publishing an application may wait.')
    print('Only the running copies remain.')


def switch(name, app, image):
    before = revision(app)
    az('containerapp', 'update', '-g', GROUP, '-n', app, '--image', image, '--query', 'name')
    wait_for(
        lambda: runs(app, image, before), APP_MINUTES,
        f'The new {name} did not become healthy. Azure keeps the previous version running if it still works.')
    print(f'{name} is healthy on the new image.', flush=True)


def revision(app):
    return az(
        'containerapp', 'show', '-g', GROUP, '-n', app, '--query',
        'properties.{image:template.containers[0].image,latest:latestRevisionName,ready:latestReadyRevisionName}')


def runs(app, image, before):
    now = revision(app)
    # Right after an update Azure can still name the old revision, which is healthy but is not the new image.
    replaced = before['image'] == image or now['latest'] != before['latest']
    return replaced and now['image'] == image and now['latest'] == now['ready']


def check_pages():
    # Host answers only on its issuer address, which may be a custom domain.
    issuer = az(
        'containerapp', 'show', '-g', GROUP, '-n', APPS['host'], '--query',
        "properties.template.containers[0].env[?name=='IdentityPlatform__IssuerUri'].value | [0]")
    for page in PAGES:
        wait_for(lambda page=page: answers(f'{issuer}{page}'), 2, f'{page} does not answer.')
    print('Host answers on its health, sign-in and key pages.')


def answers(url):
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            return response.status == 200
    except (urllib.error.URLError, TimeoutError):
        return False


def wait_for(condition, minutes, problem):
    deadline = time.monotonic() + minutes * 60
    while not condition():
        if time.monotonic() >= deadline:
            raise ReleaseError(problem)
        time.sleep(POLL_SECONDS)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('check', 'migrate', 'apps', 'retire'))
    parser.add_argument('images', type=Path)
    options = parser.parse_args(arguments)
    try:
        images = read_images(options.images)
        {'check': check, 'migrate': migrate, 'apps': apps, 'retire': retire}[options.command](images)
    except ReleaseError as problem:
        print(f'::error::{problem}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
