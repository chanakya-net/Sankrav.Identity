"""Copies a product's files so that no file in the copy is half written: copy-files.py SOURCE TARGET APP:COPY...

SOURCE holds one folder for each app, and is only read. COPY says how to copy it:
  live    Ordinary files are copied, and copied again if any of them changed meanwhile. SQLite copies its own databases.
  export  For an app whose files cannot be copied while it runs, such as RabbitMQ. It writes a complete copy of its data every day and
          then renames that folder to backup/YYYYMMDDTHHMMSSZ. Only the newest one is copied, and an old one is an error.
"""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time

ATTEMPTS = 5
PAUSE_SECONDS = 5
OLDEST_EXPORT = timedelta(hours=26)
CLOCK_DIFFERENCE = timedelta(minutes=5)
SQLITE_EXTRAS = ('-wal', '-shm', '-journal')


def is_database(path):
    if path.is_symlink() or not path.is_file():
        return False
    with path.open('rb') as file:
        return file.read(16) == b'SQLite format 3\0'


def find_databases(folder):
    return {path for path in folder.rglob('*') if is_database(path)}


def extras_of(database):
    return [Path(f'{database}{extra}') for extra in SQLITE_EXTRAS]


def state_of_files(folder):
    """Changes whenever a file is written, added, renamed or removed."""
    state = {}
    for path in folder.rglob('*'):
        if path.is_symlink() or not path.is_dir():
            details = path.lstat()
            state[path] = (details.st_ino, details.st_size, details.st_mtime_ns, details.st_ctime_ns)
    return state


def check_database(database, source):
    result = database.execute('PRAGMA integrity_check').fetchone()[0]
    if result != 'ok':
        sys.exit(f'{source} is damaged: {result}')


def copy_open_database(source, target):
    original = sqlite3.connect(f'{source.absolute().as_uri()}?mode=ro', uri=True, timeout=30)
    try:
        # Fails before anything is replaced if SQLite cannot read it here.
        original.execute('SELECT count(*) FROM sqlite_master').fetchone()
        for path in (target, *extras_of(target)):
            path.unlink(missing_ok=True)
        copy = sqlite3.connect(target)
        try:
            original.backup(copy)
            check_database(copy, source)
        finally:
            copy.close()
    finally:
        original.close()
    details = source.stat()
    os.chown(target, details.st_uid, details.st_gid)
    target.chmod(details.st_mode & 0o7777)


def copy_databases(databases, source, target):
    """Returns the ones that SQLite copied. A closed one can be unreadable without write access. It is then an ordinary file."""
    copied = set()
    for path in databases:
        copy = target / path.relative_to(source)
        try:
            copy_open_database(path, copy)
            copied.add(path)
        except sqlite3.OperationalError:
            if any(extra.exists() for extra in extras_of(path)):
                raise
            closed = sqlite3.connect(f'{copy.absolute().as_uri()}?immutable=1', uri=True)
            check_database(closed, path)
            closed.close()
    return copied


def copy_once(source, target):
    """Returns whether the copy is complete."""
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)
    try:
        databases = find_databases(source)
        before = state_of_files(source)
        subprocess.run(['cp', '-a', f'{source}/.', target], check=True, stderr=subprocess.DEVNULL)
        copied = copy_databases(databases, source, target)
        if find_databases(source) != databases:
            return False
        after = state_of_files(source)
    except (FileNotFoundError, sqlite3.DatabaseError, subprocess.CalledProcessError):
        # A file disappeared, or a database was busy or half copied.
        return False
    may_change = copied | {extra for path in copied for extra in extras_of(path)}
    return {path for path, _ in before.items() ^ after.items()} <= may_change


def newest_export(folder):
    exports = folder / 'backup'
    if exports.is_symlink() or not exports.is_dir():
        sys.exit(f'{exports} is missing or a link.')
    newest = max((path.name for path in exports.iterdir() if re.fullmatch(r'\d{8}T\d{6}Z', path.name)), default=None)
    if newest is None:
        sys.exit(f'{exports} holds no complete export.')
    export = exports / newest
    if export.is_symlink() or not export.is_dir():
        sys.exit(f'{export} is not a folder.')
    age = datetime.now(timezone.utc) - datetime.strptime(newest, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    if not -CLOCK_DIFFERENCE <= age <= OLDEST_EXPORT:
        sys.exit(f'{exports} holds no export from the last day.')
    if not any(path.is_file() and path.stat().st_size for path in export.rglob('*')):
        sys.exit(f'{export} is empty.')
    return export


def copy_app(source, target, copy):
    if source.is_symlink() or not source.is_dir():
        sys.exit(f'{source} is missing or a link.')
    for _ in range(ATTEMPTS):
        if copy == 'export':
            export = newest_export(source)
            complete = copy_once(export, target / export.relative_to(source))
        else:
            complete = copy_once(source, target)
        if complete:
            return
        time.sleep(PAUSE_SECONDS)
    sys.exit(f'The files in {source} kept changing, so there is no complete copy.')


def main():
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    for argument in sys.argv[3:]:
        app, copy = argument.split(':')
        if copy not in ('live', 'export'):
            sys.exit(f'{app} has an unknown kind of copy: {copy}')
        copy_app(source / app, target / app, copy)


if __name__ == '__main__':
    main()
