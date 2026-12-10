"""Redo a fork promotion before exposing any header files to the parser.

The journal contains both affected suffixes, not the (potentially large) common
prefix. Publishing it commits to completing the promotion. Until it is retired,
every disk operation is repeatable, including a torn overwrite of either suffix.
Only one transaction may run per headers directory, under the manager's lock.
"""

import hashlib
import json
import os
import re
from pathlib import Path


class HeaderStorageError(Exception):
    pass


_JOURNAL = '.header-swap'
_MAGIC = b'BTGHS1\n'
_BUFFER_SIZE = 1024 * 1024
_FORK_NAME = re.compile(r'fork2_[1-9][0-9]*_[0-9a-f]{0,64}_[0-9a-f]{0,64}\Z')


def _sync_directory(path: Path) -> None:
    if os.name == 'nt':
        # Windows has no directory fsync. Namespace changes below use
        # MoveFileExW(MOVEFILE_WRITE_THROUGH), and data uses os.fsync/_commit.
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(source: Path, destination: Path) -> None:
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        move = ctypes.WinDLL('kernel32', use_last_error=True).MoveFileExW
        move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        move.restype = wintypes.BOOL
        # REPLACE_EXISTING | WRITE_THROUGH. Both paths are on the same volume.
        if not move(str(source.absolute()), str(destination.absolute()), 0x1 | 0x8):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(source, destination)
        _sync_directory(destination.parent)


def _remove(path: Path) -> None:
    # Retire by a durable rename. A crash may leave the ignored .deleted file,
    # but cannot resurrect a committed journal or an obsolete fork filename.
    deleted = path.with_name(path.name + '.deleted')
    if path.exists():
        _replace(path, deleted)
    deleted.unlink(missing_ok=True)


def _sync_file(f) -> None:
    f.flush()
    os.fsync(f.fileno())


def _copy_bytes(source, destination, size: int, digest=None) -> None:
    while size:
        data = source.read(min(size, _BUFFER_SIZE))
        if not data:
            raise HeaderStorageError('truncated header swap source')
        if destination is not None:
            destination.write(data)
        if digest is not None:
            digest.update(data)
        size -= len(data)


def _header_path(root: Path, name: str) -> Path:
    if name == 'blockchain_headers':
        path = root / name
    elif isinstance(name, str) and _FORK_NAME.fullmatch(name):
        path = root / 'forks' / name
    else:
        raise HeaderStorageError('invalid path in header swap journal')
    if path.is_symlink() or path.parent.is_symlink():
        raise HeaderStorageError('symlink in header swap path')
    return path


def promote(*, headers_dir: Path, network: str, parent_path: Path,
            child_path: Path, demoted_path: Path | None, parent_offset: int) -> None:
    journal = headers_dir / _JOURNAL
    if journal.exists():
        raise HeaderStorageError('unfinished header swap; restart required')
    metadata = {
        'network': network,
        'parent': parent_path.name,
        'child': child_path.name,
        'demoted': demoted_path.name if demoted_path else None,
        'offset': parent_offset,
        'child_size': child_path.stat().st_size,
        'parent_size': parent_path.stat().st_size - parent_offset,
    }
    if parent_path == child_path or demoted_path in (parent_path, child_path):
        raise HeaderStorageError('overlapping header swap paths')
    if parent_offset < 0 or metadata['child_size'] <= 0 or metadata['parent_size'] < 0 \
            or bool(metadata['parent_size']) != bool(demoted_path):
        raise HeaderStorageError('invalid header swap ranges')
    for path in (parent_path, child_path, demoted_path):
        if path is not None and _header_path(headers_dir, path.name) != path:
            raise HeaderStorageError('invalid header swap path')
    encoded = json.dumps(metadata, sort_keys=True).encode('ascii')
    digest = hashlib.sha256(encoded)
    temporary = headers_dir / (_JOURNAL + '.tmp')
    # No canonical file is modified before this entire journal is durable.
    with open(parent_path, 'rb+') as parent, open(child_path, 'rb') as child, \
            open(temporary, 'wb') as out:
        # The prefix is not in the journal; persist earlier un-fsynced appends.
        _sync_file(parent)
        out.write(_MAGIC + len(encoded).to_bytes(4, 'little') + encoded)
        _copy_bytes(child, out, metadata['child_size'], digest)
        parent.seek(parent_offset)
        _copy_bytes(parent, out, metadata['parent_size'], digest)
        out.write(digest.digest())
        _sync_file(out)
    _replace(temporary, journal)
    recover(headers_dir=headers_dir, network=network)


def recover(*, headers_dir: Path, network: str) -> None:
    journal = headers_dir / _JOURNAL
    if journal.exists():
        with open(journal, 'rb') as source:
            if source.read(len(_MAGIC)) != _MAGIC:
                raise HeaderStorageError('invalid header swap journal')
            length = int.from_bytes(source.read(4), 'little')
            if not 0 < length <= 4096:
                raise HeaderStorageError('invalid header swap metadata length')
            encoded = source.read(length)
            try:
                meta = json.loads(encoded)
                if meta['network'] != network:
                    raise ValueError('wrong network')
                parent = _header_path(headers_dir, meta['parent'])
                child = _header_path(headers_dir, meta['child'])
                demoted = _header_path(headers_dir, meta['demoted']) if meta['demoted'] else None
                offset, child_size, parent_size = (meta[k] for k in ('offset', 'child_size', 'parent_size'))
                if any(type(n) is not int or n < 0 for n in (offset, child_size, parent_size)):
                    raise ValueError('invalid byte range')
                if not child_size or bool(parent_size) != bool(demoted):
                    raise ValueError('invalid suffix sizes')
                if parent == child or demoted in (parent, child) or child.name == 'blockchain_headers':
                    raise ValueError('overlapping paths')
                if parent.stat().st_size < offset:
                    raise ValueError('missing common prefix')
            except (ValueError, KeyError, TypeError) as e:
                raise HeaderStorageError('invalid header swap metadata') from e
            data_start = source.tell()
            if journal.stat().st_size != data_start + child_size + parent_size + 32:
                raise HeaderStorageError('incorrect header swap journal length')
            digest = hashlib.sha256(encoded)
            _copy_bytes(source, None, child_size + parent_size, digest)
            if source.read(32) != digest.digest():
                raise HeaderStorageError('header swap journal checksum mismatch')
            # The journal is immutable until BOTH destinations and the obsolete
            # filename removal are durable. Replaying any partial step is safe.
            if demoted:
                source.seek(data_start + child_size)
                staged = demoted.with_name(demoted.name + '.swap-tmp')
                with open(staged, 'wb') as out:
                    _copy_bytes(source, out, parent_size)
                    _sync_file(out)
                _replace(staged, demoted)
            source.seek(data_start)
            with open(parent, 'rb+') as out:
                out.seek(offset)
                _copy_bytes(source, out, child_size)
                out.truncate()
                _sync_file(out)
            _remove(child)
        _remove(journal)
    # Preparation and retirement debris never contain authoritative state.
    (headers_dir / (_JOURNAL + '.tmp')).unlink(missing_ok=True)
    (headers_dir / (_JOURNAL + '.deleted')).unlink(missing_ok=True)
    for path in (headers_dir / 'forks').glob('fork2_*.deleted'):
        path.unlink()
