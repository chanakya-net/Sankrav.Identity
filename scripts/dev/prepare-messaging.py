"""Local-only handoff. Copy the four scoped credentials, a product leaf and the public development CA."""
import argparse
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
        secret = values[name]
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError('Unusable credential')
        (dest / name).write_text(secret)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    parser.add_argument('mode', choices=['sim', 'metatest'])
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    folder = args.output.resolve()
    os.chdir(Path(__file__).resolve().parents[2])
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.parent.stat().st_mode & 0o077 or folder.exists():
        raise ValueError('Choose a new output under an operator-private directory')
    product = 'messages-' + args.mode
    dns = 'messages.sankrav.test' if args.mode == 'sim' else 'messages-meta.sankrav.test'
    with tempfile.TemporaryDirectory(dir=folder.parent) as path:
        dest = Path(path)
        read(args.project, 'host', ['identity--code-redemption--' + product + '-web-local',
             'identity--status-query--' + product, 'identity--product-signal--' + product], dest)
        read(args.project, 'worker', ['identity--event-delivery--' + product], dest)
        ca = Path('.local-certs/sankrav-local-ca.pem')
        (dest / 'ca.pem').write_bytes(ca.read_bytes())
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
