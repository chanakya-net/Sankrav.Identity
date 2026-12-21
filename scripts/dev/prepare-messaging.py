"""Local-only handoff. Copy the five scoped credentials, a product leaf and the public development CA."""
import argparse
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile


def read(project, role, requested, dest):
    content = subprocess.check_output(['docker', 'compose', '-p', project, 'exec', '-T',
                                       'identity-' + role, 'cat', f'/{role}-secrets/{role}-secrets.json'])
    values = json.loads(content)
    for name in requested:
        secret = values.get(name)
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError('Unusable credential. Rebuild and run the matching local Identity migration/seed first.')
        (dest / name).write_text(secret)


def upgrade(folder, dest, invitation):
    # Preserve the mounted directory and leaf certificate. Never rotate or mix existing credentials.
    if not folder.is_dir() or folder.stat().st_uid != os.getuid():
        raise ValueError('Choose an existing handoff directory owned by this operator')
    for item in dest.iterdir():
        previous = folder / item.name
        if item.name == invitation and not previous.exists():
            continue
        if previous.is_symlink() or not previous.is_file() or not hmac.compare_digest(previous.read_bytes(), item.read_bytes()):
            raise ValueError('Existing handoff differs from the selected project, mode or local CA')
    target = folder / invitation
    if target.exists():
        return
    mode = folder.stat().st_mode & 0o777
    source = dest / invitation
    source.chmod(0o444)
    try:
        folder.chmod(mode | 0o200)
        os.link(source, target)
    finally:
        folder.chmod(mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    parser.add_argument('mode', choices=['sim', 'metatest'])
    parser.add_argument('output', type=Path)
    parser.add_argument('--upgrade', action='store_true', help='Add the invitation credential to a matching existing handoff')
    args = parser.parse_args()
    os.umask(0o077)
    if args.output.is_symlink():
        raise ValueError('Handoff directory cannot be a symbolic link')
    folder = args.output.resolve()
    os.chdir(Path(__file__).resolve().parents[2])
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.parent.stat().st_mode & 0o077 or folder.exists() != args.upgrade:
        raise ValueError('Use a private parent and a new directory, or --upgrade for an existing handoff')
    product = 'messages-' + args.mode
    dns = 'messages.sankrav.test' if args.mode == 'sim' else 'messages-meta.sankrav.test'
    with tempfile.TemporaryDirectory(dir=folder.parent) as path:
        dest = Path(path)
        invitation = 'identity--product-invitation--' + product + '-web-local'
        read(args.project, 'host', [invitation, 'identity--code-redemption--' + product + '-web-local',
             'identity--status-query--' + product, 'identity--product-signal--' + product], dest)
        read(args.project, 'worker', ['identity--event-delivery--' + product], dest)
        ca = Path('.local-certs/sankrav-local-ca.pem')
        (dest / 'ca.pem').write_bytes(ca.read_bytes())
        if args.upgrade:
            upgrade(folder, dest, invitation)
            return
        (dest / 'ext').write_text('authorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\n'
                                  'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:' + dns + ',DNS:localhost\n')
        subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + dns,
                        '-keyout', dest / 'tls.key', '-out', dest / 'leaf.csr'], check=True, stderr=subprocess.DEVNULL)
        subprocess.run(['openssl', 'x509', '-req', '-in', dest / 'leaf.csr', '-CA', ca,
                        '-CAkey', '.local-certs/sankrav-local-ca-key.pem', '-set_serial', '0x' + os.urandom(16).hex(),
                        '-days', '14', '-sha256', '-extfile', dest / 'ext', '-out', dest / 'tls.crt'], check=True)
        (dest / 'ext').unlink()
        (dest / 'leaf.csr').unlink()
        # Only the single-product directory is bind-mounted into the unprivileged local Admin.
        # The outer directory must stay private to the current operator on the host.
        if folder.parent.stat().st_mode & 0o077 or folder.exists():
            raise ValueError('Choose a new output under an operator-private directory')
        for file in dest.iterdir():
            file.chmod(0o444)
        dest.chmod(0o555)
        dest.rename(folder)


if __name__ == '__main__':
    main()
