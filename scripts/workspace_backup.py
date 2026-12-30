"""Cold backup and verified restore of TraceLens Local or Team accounts. No remote API."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import zipfile
import zlib

SCHEMA = 'tracelens.workspace/1'
NAME = re.compile(r'(?:[a-z][a-z0-9_-]{0,31}/)?(?:cases\.sqlite3|config\.json)|\.review\.sqlite3')
MANIFEST = 'workspace-manifest.json'
MIB = 1024 * 1024
MAX_JSON = 8 * MIB
DEFAULT_MAX_MIB = 8192
MAX_FILES = 65536


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate JSON key')
    return result


def validate_file(path):
    if path.name == 'config.json':
        if path.stat().st_size > MAX_JSON or not isinstance(
                json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object), dict):
            raise ValueError('Invalid configuration')
        return
    # Only open the unpacked, private copy. Never create a journal in the original workspace.
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        if path.name == '.review.sqlite3':
            table, columns = 'jobs', {'id', 'scope', 'owner', 'doc'}
        else:
            table, columns = 'cases', {'id', 'document', 'updated_at'}
        if not db.execute("""SELECT 1 FROM sqlite_master WHERE name=? AND type='table'
                             AND rootpage>0""", (table,)).fetchone():
            raise ValueError('Wrong database type')
        if not columns.issubset({row[1] for row in db.execute('PRAGMA table_info(' + table + ')')}):
            raise ValueError('Missing workspace database columns')
        if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise ValueError('SQLite consistency check failed')
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('SQLite foreign key check failed')


def copy_and_hash(source, target, size):
    digest = hashlib.sha256()
    for block in iter(lambda: source.read(MIB), b''):
        size -= len(block)
        if size < 0:
            raise ValueError('File exceeded declared size')
        digest.update(block)
        target.write(block)
    if size:
        raise ValueError('Truncated file')
    return digest.hexdigest()


def signature(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('Expected a regular file without links')
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size


@contextmanager
def open_regular(path, expected=None):
    initial = signature(path.lstat())
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if signature(os.fstat(stream.fileno())) != initial or (expected is not None and expected != initial):
            raise ValueError('File changed while opening')
        yield stream
        if signature(os.fstat(stream.fileno())) != initial:
            raise ValueError('File changed during verification')


def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Select a workspace directory')
    items = {}
    for directory, dirs, names in os.walk(root, onerror=raise_walk_error):
        base = Path(directory)
        if dirs and (base != root or any((base / d).is_symlink() or not NAME.fullmatch(d + '/cases.sqlite3')
                                         for d in dirs)):
            raise ValueError('Unexpected directory or symbolic link')
        for name in names:
            if name.endswith(('-wal', '-journal', '-shm')):
                raise ValueError('Stop TraceLens and all MCP clients before backup')
            path = base / name
            items[path.relative_to(root).as_posix()] = signature(path.lstat())
    validate_names(items)
    return items


def raise_walk_error(error):
    raise error


def validate_names(names):
    if not names or len(names) > MAX_FILES or any(not NAME.fullmatch(k) for k in names):
        raise ValueError('Invalid workspace inventory')
    if not any(k.endswith('cases.sqlite3') for k in names):
        raise ValueError('No workspace database found')
    if any('/' in k for k in names):
        if 'cases.sqlite3' in names:
            raise ValueError('Mixed Local and Team workspaces')
        if '.review.sqlite3' not in names:
            raise ValueError('Missing shared Team database')
    for name in names:
        if name.endswith('config.json') and name[:-11] + 'cases.sqlite3' not in names:
            raise ValueError('Orphaned configuration')


def check_sizes(sizes, max_mib):
    if type(max_mib) is not int or max_mib < 1 or sum(sizes.values()) > max_mib * MIB:
        raise ValueError('Workspace exceeds the uncompressed --max-mib limit')
    if any(size > MAX_JSON for name, size in sizes.items() if name.endswith('config.json')):
        raise ValueError('Configuration exceeds 8 MiB')


def backup(root, path, *, max_mib=DEFAULT_MAX_MIB):
    if root.is_symlink():
        raise ValueError('Workspace must be a directory')
    root = root.resolve()
    if path.parent.resolve().is_relative_to(root):
        raise ValueError('Save the archive outside the workspace')
    if path.exists() or path.is_symlink():
        raise FileExistsError('Archive already exists')
    items = inventory(root)
    check_sizes({k: s[-1] for k, s in items.items()}, max_mib)
    hashes = {}
    with tempfile.TemporaryDirectory(dir=str(path.parent)) as scratch:
        tmp = Path(scratch) / 'snapshot.zip'
        with zipfile.ZipFile(tmp, 'x', zipfile.ZIP_DEFLATED) as z:
            os.chmod(tmp, 0o600)
            for name, expected in sorted(items.items()):
                with open_regular(root / name, expected) as src, z.open(name, 'w', force_zip64=True) as dst:
                    hashes[name] = copy_and_hash(src, dst, expected[-1])
            z.writestr(MANIFEST, json.dumps(dict(schema=SCHEMA, files=hashes)))
        restore(tmp, max_mib=max_mib)
        if inventory(root) != items:
            raise ValueError('Workspace changed. Stop services and try again')
        # Publish a complete, verified archive without replacing a concurrently created file.
        os.link(tmp, path)
    return len(hashes)


def read_manifest(z, max_mib):
    entries = z.infolist()
    names = set(z.namelist())
    if (len(entries) > MAX_FILES + 1 or len(names) != len(entries)
            or MANIFEST not in names or z.getinfo(MANIFEST).file_size > MAX_JSON):
        raise ValueError('Invalid manifest or duplicate entries')
    for entry in entries:
        if (entry.orig_filename != entry.filename or entry.flag_bits & 1
                or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
            raise ValueError('Unsupported archive entry')
    doc = json.loads(z.read(MANIFEST), object_pairs_hook=unique_object)
    if not isinstance(doc, dict) or doc.get('schema') != SCHEMA or not isinstance(doc.get('files'), dict):
        raise ValueError('Unknown backup format')
    hashes = doc['files']
    validate_names(hashes)
    if names != {MANIFEST, *hashes}:
        raise ValueError('The archive has missing or unknown entries')
    if any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in hashes.values()):
        raise ValueError('Invalid file digest')
    check_sizes({name: z.getinfo(name).file_size for name in hashes}, max_mib)
    return hashes


def restore(path, destination=None, *, max_mib=DEFAULT_MAX_MIB):
    if destination is not None and (destination.exists() or destination.is_symlink()):
        raise ValueError('Restore only to a new, unused directory')
    parent = str(destination.parent.resolve()) if destination is not None else None
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        root = Path(scratch).resolve() / 'restored'
        with open_regular(path) as stream, zipfile.ZipFile(stream) as z:
            hashes = read_manifest(z, max_mib)
            root.mkdir(mode=0o700)
            for name, expected in hashes.items():
                out = root / name
                out.parent.mkdir(exist_ok=True, mode=0o700)
                with z.open(name) as src, out.open('xb') as dst:
                    os.chmod(out, 0o600)
                    if copy_and_hash(src, dst, z.getinfo(name).file_size) != expected:
                        raise ValueError('File checksum mismatch')
                validate_file(out)
        if destination is not None:
            if destination.exists() or destination.is_symlink():
                raise ValueError('Destination already exists')
            root.rename(destination)
    return len(hashes)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='TraceLens offline workspace backup and restore')
    commands = parser.add_subparsers(dest='action', required=True)
    create = commands.add_parser('backup', help='Stop all services first. Protect these unencrypted archives.')
    create.add_argument('workspace', type=Path)
    create.add_argument('archive', type=Path)
    verify = commands.add_parser('verify')
    verify.add_argument('archive', type=Path)
    recover = commands.add_parser('restore')
    recover.add_argument('archive', type=Path)
    recover.add_argument('destination', type=Path)
    for command in (create, verify, recover):
        command.add_argument('--max-mib', type=int, default=DEFAULT_MAX_MIB,
                             help='maximum uncompressed workspace size in MiB (default: %(default)s)')
    args = parser.parse_args()
    try:
        if args.action == 'backup':
            count = backup(args.workspace, args.archive, max_mib=args.max_mib)
        else:
            count = restore(args.archive, getattr(args, 'destination', None), max_mib=args.max_mib)
        print('TraceLens', args.action, 'OK ·', count, 'verified files')
    except (ValueError, KeyError, OSError, sqlite3.Error, zipfile.BadZipFile, zlib.error, EOFError,
            RecursionError, NotImplementedError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
