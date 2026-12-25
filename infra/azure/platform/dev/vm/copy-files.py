"""Copies the products' folders so that no file in the copy is half written: copy-files.py SOURCE TARGET

SOURCE holds PRODUCT/APP folders. What the copy contains depends on the files:
  ordinary files    copied, and copied again if any of them changed meanwhile
  SQLite databases  copied by SQLite itself, while the app keeps using them
  a folder "backup" copied instead of the rest of the app's folder. An app whose files cannot be copied while it runs, such as
                    RabbitMQ, exports its own copy there every day. An old export is an error.
"""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

ATTEMPTS = 5
PAUSE_SECONDS = 5
OLDEST_EXPORT_SECONDS = 26 * 3600
SQLITE_EXTRAS = ('-wal', '-shm', '-journal')


def is_database(path):
    if path.is_symlink() or not path.is_file():
        return False
    with path.open('rb') as file:
        return file.read(16) == b'SQLite format 3\0'


def find_databases(folder):
    return {path for path in folder.rglob('*') if is_database(path)}


def state_of_files(folder, databases):
    """Changes whenever an ordinary file is written, added, renamed or removed."""
    skipped = databases | {Path(f'{path}{extra}') for path in databases for extra in SQLITE_EXTRAS}
    state = {}
    for path in folder.rglob('*'):
        if path not in skipped and not path.is_dir():
            details = path.lstat()
            state[path] = (details.st_ino, details.st_size, details.st_mtime_ns, details.st_ctime_ns)
    return state


def copy_database(source, target):
    for extra in ('', *SQLITE_EXTRAS):
        Path(f'{target}{extra}').unlink(missing_ok=True)
    original = sqlite3.connect(f'{source.absolute().as_uri()}?mode=rw', uri=True, timeout=30)
    copy = sqlite3.connect(target)
    try:
        original.backup(copy)
        result = copy.execute('PRAGMA integrity_check').fetchone()[0]
    finally:
        copy.close()
        original.close()
    if result != 'ok':
        sys.exit(f'{source} is damaged: {result}')
    details = source.stat()
    os.chown(target, details.st_uid, details.st_gid)
    target.chmod(details.st_mode & 0o7777)


def copy_once(source, target):
    """Returns whether the copy is complete."""
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)
    try:
        databases = find_databases(source)
        before = state_of_files(source, databases)
        subprocess.run(['cp', '-a', f'{source}/.', target], check=True, stderr=subprocess.DEVNULL)
        for database in databases:
            copy_database(database, target / database.relative_to(source))
        return find_databases(source) == databases and state_of_files(source, databases) == before
    except (FileNotFoundError, subprocess.CalledProcessError):
        # A file disappeared while it was copied.
        return False


def check_export(folder):
    newest = max((path.stat().st_mtime for path in folder.rglob('*') if path.is_file()), default=0)
    if time.time() - newest > OLDEST_EXPORT_SECONDS:
        sys.exit(f'{folder} holds no export from the last day.')


def copy_app(source, target):
    export = source / 'backup'
    if export.is_dir():
        check_export(export)
        source, target = export, target / 'backup'
    for _ in range(ATTEMPTS):
        if copy_once(source, target):
            return
        time.sleep(PAUSE_SECONDS)
    sys.exit(f'The files in {source} kept changing, so there is no complete copy.')


def main():
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    for app in sorted(source.glob('*/*')):
        if app.is_dir() and not app.is_symlink():
            copy_app(app, target / app.relative_to(source))


if __name__ == '__main__':
    main()
