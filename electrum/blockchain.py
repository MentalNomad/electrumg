# Electrum - lightweight Bitcoin client
# Copyright (C) 2012 thomasv@ecdsa.org
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import os
import threading
import time
from collections import ChainMap, OrderedDict
from contextlib import closing
from functools import lru_cache
from typing import Optional, Dict, Mapping, Sequence, TYPE_CHECKING
from pathlib import Path

from . import util
from .bitcoin import hash_encode
from .crypto import sha256d
from . import constants
from . import header_storage
from .util import bfh, with_lock
from .logging import Logger
from .equihash import is_gbp_valid

if TYPE_CHECKING:
    from .simple_config import SimpleConfig


HEADER_SIZE = 80  # bytes
CHUNK_SIZE = 2016  # num headers in a difficulty retarget period

# see https://github.com/bitcoin/bitcoin/blob/feedb9c84e72e4fff489810a2bbeec09bcda5763/src/chainparams.cpp#L76
MAX_TARGET = 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff  # compact: 0x1d00ffff


class MissingHeader(Exception):
    pass


class InvalidHeader(Exception):
    pass


def _block_work(target: int) -> int:
    if target <= 0 or target >= (1 << 256):
        raise InvalidHeader(f'invalid target for work calculation: {target}')
    # Bitcoin Core's GetBlockProof: (~target / (target + 1)) + 1.
    return (((1 << 256) - 1 - target) // (target + 1)) + 1


def _digishield_target(average_target: int, actual_timespan: int, *, window: int,
                       spacing: int, max_adjust_up: int, max_adjust_down: int,
                       pow_limit: int) -> int:
    min_timespan = window * spacing * (100 - max_adjust_up) // 100
    max_timespan = window * spacing * (100 + max_adjust_down) // 100
    actual_timespan = max(min_timespan, min(max_timespan, actual_timespan))
    # Match Core's arith_uint256 operation order, which truncates this divide first.
    return min(pow_limit, (average_target // (window * spacing)) * actual_timespan)


def _compact_size(value: int) -> bytes:
    if value < 0xfd:
        return bytes((value,))
    if value <= 0xffff:
        return b'\xfd' + value.to_bytes(2, 'little')
    if value <= 0xffffffff:
        return b'\xfe' + value.to_bytes(4, 'little')
    raise InvalidHeader('CompactSize value out of range')


def _read_compact_size(raw: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(raw):
        raise InvalidHeader('missing CompactSize')
    marker = raw[offset]
    width = {0xfd: 2, 0xfe: 4, 0xff: 8}.get(marker, 0)
    if not width:
        return marker, offset + 1
    end = offset + 1 + width
    if end > len(raw):
        raise InvalidHeader('truncated CompactSize')
    value = int.from_bytes(raw[offset + 1:end], 'little')
    if value < {2: 0xfd, 4: 0x10000, 8: 0x100000000}[width]:
        raise InvalidHeader('non-canonical CompactSize')
    return value, end


def _equihash_params(height: int):
    n, k, personalization = (constants.net.EQUIHASH_PARAMS_FORK
                               if height >= constants.net.EQUIHASH_FORK_HEIGHT
                               else constants.net.EQUIHASH_PARAMS)
    return n, k, personalization


def _solution_size(height: int) -> int:
    n, k, _ = _equihash_params(height)
    return ((1 << k) * (n // (k + 1) + 1)) // 8


def header_size(height: int) -> int:
    """Return the exact ElectrumX-compatible BTG header wrapper size."""
    if height < constants.net.BTG_HEIGHT:
        return 141  # 140-byte extended prefix plus CompactSize(0)
    solution_size = _solution_size(height)
    return 140 + len(_compact_size(solution_size)) + solution_size


def _headers_byte_length(start_height: int, end_height: int) -> int:
    """Total bytes in [start_height, end_height), using the three BTG eras."""
    if end_height <= start_height:
        return 0
    total = 0
    legacy_end = min(end_height, constants.net.BTG_HEIGHT)
    if start_height < legacy_end:
        total += (legacy_end - start_height) * 141
    old_equihash_start = max(start_height, constants.net.BTG_HEIGHT)
    old_equihash_end = min(end_height, constants.net.EQUIHASH_FORK_HEIGHT)
    if old_equihash_start < old_equihash_end:
        total += (old_equihash_end - old_equihash_start) * header_size(old_equihash_start)
    new_equihash_start = max(start_height, constants.net.EQUIHASH_FORK_HEIGHT)
    if new_equihash_start < end_height:
        total += (end_height - new_equihash_start) * header_size(new_equihash_start)
    return total


def split_headers(raw: bytes, start_height: int, count: Optional[int] = None) -> list[bytes]:
    """Split a server batch using height-derived sizes; reject trailing/truncated data."""
    if count is not None and (count < 0 or count > CHUNK_SIZE):
        raise InvalidHeader(f'invalid header count: {count}')
    result = []
    offset = 0
    max_count = count if count is not None else CHUNK_SIZE
    while len(result) < max_count and (count is not None or offset < len(raw)):
        height = start_height + len(result)
        size = header_size(height)
        if offset + size > len(raw):
            raise InvalidHeader(f'truncated header batch at height {height}')
        result.append(raw[offset:offset + size])
        offset += size
    if not result:
        raise InvalidHeader('empty header batch')
    if offset != len(raw):
        raise InvalidHeader(f'trailing bytes in header batch: {len(raw) - offset}')
    return result


def _stored_header_count(start_height: int, byte_length: int) -> int:
    """Count file records arithmetically; the RPC batch limit does not apply."""
    if byte_length < 0:
        raise ValueError('negative header byte length')
    height = start_height
    for boundary in (constants.net.BTG_HEIGHT, constants.net.EQUIHASH_FORK_HEIGHT, None):
        if boundary is not None and height >= boundary:
            continue
        size = header_size(height)
        count = byte_length // size
        if boundary is not None:
            count = min(count, boundary - height)
        height += count
        byte_length -= count * size
        if byte_length == 0:
            return height - start_height
        if boundary is None or height < boundary:
            raise InvalidHeader('truncated stored header range')


def serialize_header(header_dict: dict) -> bytes:
    height = int(header_dict['block_height'])
    prefix = (int(header_dict['version']).to_bytes(4, 'little')
              + bfh(header_dict['prev_block_hash'])[::-1]
              + bfh(header_dict['merkle_root'])[::-1])
    reserved = bfh(header_dict.get('reserved', '00' * 28))[::-1]
    nonce_value = header_dict['nonce']
    nonce = (int(nonce_value).to_bytes(32, 'little') if isinstance(nonce_value, int)
             else bfh(nonce_value)[::-1])
    solution = bfh(header_dict.get('solution', ''))[::-1]
    expected_solution_size = _solution_size(height) if height >= constants.net.BTG_HEIGHT else 0
    if len(reserved) != 28 or len(nonce) != 32 or len(solution) != expected_solution_size:
        raise InvalidHeader('incorrect header reserved, nonce, or solution width')
    return (prefix + height.to_bytes(4, 'little') + reserved
            + int(header_dict['timestamp']).to_bytes(4, 'little')
            + int(header_dict['bits']).to_bytes(4, 'little') + nonce
            + _compact_size(len(solution)) + solution)


def deserialize_header(s: bytes, height: int) -> dict:
    if not s:
        raise InvalidHeader('Invalid header: {}'.format(s))
    if len(s) != header_size(height):
        raise InvalidHeader('Invalid header length: {}'.format(len(s)))
    h = {}
    h['version'] = int.from_bytes(s[0:4], byteorder='little')
    h['prev_block_hash'] = hash_encode(s[4:36])
    h['merkle_root'] = hash_encode(s[36:68])
    encoded_height = int.from_bytes(s[68:72], 'little')
    if encoded_height != height:
        raise InvalidHeader(f'encoded header height {encoded_height} != context {height}')
    h['reserved'] = s[72:100][::-1].hex()
    h['timestamp'] = int.from_bytes(s[100:104], 'little')
    h['bits'] = int.from_bytes(s[104:108], 'little')
    h['nonce'] = s[108:140][::-1].hex()
    sol_len, sol_offset = _read_compact_size(s, 140)
    expected_solution_size = _solution_size(height) if height >= constants.net.BTG_HEIGHT else 0
    if sol_len != expected_solution_size or sol_offset + sol_len != len(s):
        raise InvalidHeader('non-canonical or incorrect solution length')
    h['solution'] = s[sol_offset:][::-1].hex()
    h['block_height'] = height
    return h


def hash_header(header: Optional[dict]) -> str:
    if header is None:
        return '0' * 64
    if header.get('prev_block_hash') is None:
        header['prev_block_hash'] = '00'*32
    if int(header.get('block_height', -1)) < constants.net.BTG_HEIGHT:
        extended = serialize_header(header)
        raw = extended[:68] + extended[100:108] + extended[108:112]
    else:
        raw = serialize_header(header)
    return hash_raw_header(raw)


def hash_raw_header(header: bytes) -> str:
    assert isinstance(header, bytes)
    return hash_encode(sha256d(header))


pow_hash_header = hash_header


# block hash -> chain work; up to and including that block
_CHAINWORK_CACHE = OrderedDict({
    "0000000000000000000000000000000000000000000000000000000000000000": 0,  # virtual block at height -1
})  # type: OrderedDict[str, int]
_CHAINWORK_CACHE_SIZE = 8192


class BlockchainManager(Logger):

    def __init__(self, *, headers_dir: Path):
        Logger.__init__(self)
        self.headers_dir = headers_dir
        self.forks_dir = headers_dir / 'forks'
        util.make_dir(self.forks_dir)

        # key: blockhash hex at forkpoint
        # the chain at some key is the best chain that includes the given hash
        self.blockchains = {}  # type: Dict[str, Blockchain]
        # Shared by all chains: promotion changes files and ancestry together.
        self.blockchains_lock = threading.RLock()
        self._storage_needs_recovery = False

        header_storage.recover(headers_dir=headers_dir, network=constants.net.NET_NAME)
        self._read_blockchains()
        self._init_headers_file_for_best_chain()
        self.logger.info(f"blockchains {list(map(lambda b: b.forkpoint, self.blockchains.values()))}")

    @classmethod
    def from_config(cls, config: 'SimpleConfig') -> 'BlockchainManager':
        headers_dir = util.get_headers_dir(config)
        return cls(headers_dir=Path(headers_dir))

    def _read_blockchains(self):
        best_chain = Blockchain(
            bc_mgr=self,
            forkpoint=0,
            parent=None,
            forkpoint_hash=constants.net.GENESIS,
            prev_hash=None,
        )
        self.blockchains[constants.net.GENESIS] = best_chain
        best_chain.validate_stored_headers()

        # consistency checks
        if best_chain.height() > constants.net.max_checkpoint():
            header_after_cp = best_chain.read_header(constants.net.max_checkpoint()+1)
            if not header_after_cp or not best_chain.can_connect(header_after_cp, check_height=False):
                self.logger.warning("[blockchain] deleting best chain. cannot connect header after last cp to last cp.")
                best_chain.path().unlink()
                best_chain.update_size()

        # forks
        # files are named as: fork2_{forkpoint}_{prev_hash}_{first_hash}
        l = filter(lambda x: x.startswith('fork2_') and '.' not in x, os.listdir(self.forks_dir))
        l = sorted(l, key=lambda x: int(x.split('_')[1]))  # sort by forkpoint

        for filename in l:
            self._instantiate_chain(filename)

    def _instantiate_chain(self, filename: str):
        __, forkpoint, prev_hash, first_hash = filename.split('_')
        forkpoint = int(forkpoint)
        prev_hash = (64-len(prev_hash)) * "0" + prev_hash  # left-pad with zeroes
        first_hash = (64-len(first_hash)) * "0" + first_hash
        # forks below the max checkpoint are not allowed
        if forkpoint <= constants.net.max_checkpoint():
            self._delete_chain(filename, "deleting fork below max checkpoint")
            return
        # find parent (sorting by forkpoint guarantees it's already instantiated)
        for parent in self.blockchains.values():
            if parent.check_hash(forkpoint - 1, prev_hash):
                break
        else:
            self._delete_chain(filename, "cannot find parent for chain")
            return
        b = Blockchain(
            bc_mgr=self,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=first_hash,
            prev_hash=prev_hash,
        )
        # consistency checks
        h = b.read_header(b.forkpoint)
        if first_hash != hash_header(h):
            self._delete_chain(filename, "incorrect first hash for chain")
            return
        if not b.parent.can_connect(h, check_height=False):
            self._delete_chain(filename, "cannot connect chain to parent")
            return
        b.validate_stored_headers()
        chain_id = b.get_id()
        assert first_hash == chain_id, (first_hash, chain_id)
        self.blockchains[chain_id] = b

    def _delete_chain(self, filename: str, reason: str):
        self.logger.info(f"[blockchain] deleting chain {filename}: {reason}")
        file = self.forks_dir / filename
        file.unlink()

    def _init_headers_file_for_best_chain(self):
        b = self.get_best_chain()
        filename = b.path()
        length = sum(header_size(h) for h in range(len(constants.net.CHECKPOINTS) * CHUNK_SIZE))
        if not filename.exists() or filename.stat().st_size < length:
            with open(filename, 'wb') as f:
                if length > 0:
                    f.seek(length - 1)
                    f.write(b'\x00')
            util.ensure_sparse_file(filename)
        with b.lock:
            b.update_size()

    def get_best_chain(self) -> 'Blockchain':
        with self.blockchains_lock:
            return self.blockchains[constants.net.GENESIS]

    def check_header(self, header: dict) -> Optional['Blockchain']:
        """Returns any Blockchain that contains header, or None."""
        if type(header) is not dict:
            return None
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.forkpoint <= header['block_height'] and b.check_header(header):
                return b
        return None

    def can_connect(self, header: dict) -> Optional['Blockchain']:
        """Returns the Blockchain that has a tip that directly links up
        with header, or None.
        """
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.can_connect(header):
                return b
        return None

    def get_chains_that_contain_header(self, height: int, header_hash: str) -> Sequence['Blockchain']:
        """Returns a list of Blockchains that contain header, best chain first."""
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        chains = [chain for chain in chains
                  if chain.check_hash(height=height, header_hash=header_hash)]
        chains = sorted(chains, key=lambda x: x.get_chainwork(), reverse=True)
        return chains


class Blockchain(Logger):
    """
    Manages blockchain headers and their verification
    """

    def __init__(
        self,
        *,
        bc_mgr: 'BlockchainManager',
        forkpoint: int,
        parent: Optional['Blockchain'],
        forkpoint_hash: str,
        prev_hash: Optional[str],
    ):
        assert isinstance(forkpoint_hash, str) and len(forkpoint_hash) == 64, forkpoint_hash
        assert (prev_hash is None) or (isinstance(prev_hash, str) and len(prev_hash) == 64), prev_hash
        # assert (parent is None) == (forkpoint == 0)
        if 0 < forkpoint <= constants.net.max_checkpoint():
            raise Exception(f"cannot fork below max checkpoint. forkpoint: {forkpoint}")
        Logger.__init__(self)
        self.bc_mgr = bc_mgr
        if parent is not None:
            assert bc_mgr is parent.bc_mgr
        self.forkpoint = forkpoint  # height of first header
        self.parent = parent
        self._forkpoint_hash = forkpoint_hash  # blockhash at forkpoint. "first hash"
        self._prev_hash = prev_hash  # blockhash immediately before forkpoint
        self._retired = False
        self.lock = bc_mgr.blockchains_lock
        self.update_size()

    @property
    def checkpoints(self):
        return constants.net.CHECKPOINTS

    def get_max_child(self) -> Optional[int]:
        children = self.get_direct_children()
        return max([x.forkpoint for x in children]) if children else None

    def get_max_forkpoint(self) -> int:
        """Returns the max height where there is a fork
        related to this chain.
        """
        mc = self.get_max_child()
        return mc if mc is not None else self.forkpoint

    def get_direct_children(self) -> Sequence['Blockchain']:
        with self.bc_mgr.blockchains_lock:
            return list(filter(lambda y: y.parent==self, self.bc_mgr.blockchains.values()))

    def get_parent_heights(self) -> Mapping['Blockchain', int]:
        """Returns map: (parent chain -> height of last common block)"""
        with self.lock, self.bc_mgr.blockchains_lock:
            result = {self: self.height()}
            chain = self
            while True:
                parent = chain.parent
                if parent is None: break
                result[parent] = chain.forkpoint - 1
                chain = parent
            return result

    def get_height_of_last_common_block_with_chain(self, other_chain: 'Blockchain') -> int:
        last_common_block_height = 0
        our_parents = self.get_parent_heights()
        their_parents = other_chain.get_parent_heights()
        for chain in our_parents:
            if chain in their_parents:
                h = min(our_parents[chain], their_parents[chain])
                last_common_block_height = max(last_common_block_height, h)
        return last_common_block_height

    @with_lock
    def get_branch_size(self) -> int:
        return self.height() - self.get_max_forkpoint() + 1

    def get_name(self) -> str:
        return self.get_hash(self.get_max_forkpoint()).lstrip('0')[0:10]

    def check_header(self, header: dict) -> bool:
        header_hash = hash_header(header)
        height = header.get('block_height')
        return self.check_hash(height, header_hash)

    def check_hash(self, height: int, header_hash: str) -> bool:
        """Returns whether the hash of the block at given height
        is the given hash.
        """
        assert isinstance(header_hash, str) and len(header_hash) == 64, header_hash  # hex
        try:
            return header_hash == self.get_hash(height)
        except Exception:
            return False

    def fork(parent, header: dict) -> 'Blockchain':
        if not parent.can_connect(header, check_height=False):
            raise Exception("forking header does not connect to parent chain")
        forkpoint = header.get('block_height')
        self = Blockchain(
            bc_mgr=parent.bc_mgr,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=hash_header(header),
            prev_hash=parent.get_hash(forkpoint-1),
        )
        self.assert_headers_file_available(parent.path())
        open(self.path(), 'w+').close()
        self.save_header(header)
        # put into global dict. note that in some cases
        # save_header might have already put it there but that's OK
        chain_id = self.get_id()
        with parent.bc_mgr.blockchains_lock:
            parent.bc_mgr.blockchains[chain_id] = self
        return self

    @with_lock
    def height(self) -> int:
        return self.forkpoint + self.size() - 1

    @with_lock
    def size(self) -> int:
        self._assert_storage_available()
        return self._size

    @with_lock
    def update_size(self) -> None:
        p = self.path()
        if not p.exists():
            self._size = 0
            return
        file_size = os.path.getsize(p)
        count = 0
        consumed = 0
        with open(p, 'rb+') as f:
            while consumed < file_size:
                height = self.forkpoint + count
                expected = header_size(height)
                if consumed + expected > file_size:
                    # An interrupted append may leave a torn final header. Discard it.
                    f.truncate(consumed)
                    f.flush()
                    os.fsync(f.fileno())
                    break
                f.seek(consumed)
                raw = f.read(expected)
                if any(raw):
                    try:
                        deserialize_header(raw, height)
                    except InvalidHeader:
                        f.truncate(consumed)
                        f.flush()
                        os.fsync(f.fileno())
                        break
                count += 1
                consumed += expected
        self._size = count

    def _count_at_offset(self, offset: int) -> int:
        """Return the number of height-sized records ending at a byte offset."""
        if offset < 0:
            raise ValueError(f'negative header offset: {offset}')
        low, high = 0, max(self._size + 1, 1)
        while low <= high:
            middle = (low + high) // 2
            length = self._offset(self.forkpoint + middle) if middle else 0
            if length == offset:
                return middle
            if length < offset:
                low = middle + 1
            else:
                high = middle - 1
        raise ValueError(f'offset {offset} is not a header boundary')

    def _offset(self, height: int) -> int:
        """Byte offset of a height in this chain's variable-size header file."""
        if height < self.forkpoint:
            raise ValueError('height precedes this chain file')
        return _headers_byte_length(self.forkpoint, height)

    def _byte_length(self, start_height: int, count: int) -> int:
        return _headers_byte_length(start_height, start_height + count)

    def _iter_local_headers(self, start_height: int, end_height: int, *, reverse=False):
        """Read a local height range with one file handle, avoiding one open per header."""
        if end_height < start_height:
            return
        with open(self.path(), 'rb') as f:
            f.seek(self._offset(start_height))
            heights = (range(end_height, start_height - 1, -1) if reverse
                       else range(start_height, end_height + 1))
            for height in heights:
                if reverse:
                    f.seek(self._offset(height))
                raw = f.read(header_size(height))
                if len(raw) != header_size(height) or not any(raw):
                    raise MissingHeader(height)
                yield deserialize_header(raw, height)

    def validate_stored_headers(self) -> None:
        """Authenticate persisted local headers before a chain is made available."""
        path = self.path()
        if not path.exists() or self._size == 0:
            return
        trusted_checkpoint_end = (len(constants.net.CHECKPOINTS) * CHUNK_SIZE - 1
                                  if constants.net.CHECKPOINTS else -1)
        start_height = self.forkpoint
        count = self._size
        valid_count = 0
        received = {}
        lookback = max(constants.net.POW_TARGET_TIMESPAN_LEGACY // constants.net.POW_TARGET_SPACING,
                       constants.net.DIGI_AVERAGING_WINDOW + 11,
                       constants.net.LWMA_AVERAGING_WINDOW + 1, 11)
        previous_hash = self.get_hash(start_height - 1)
        with open(path, 'rb+') as f:
            for index in range(count):
                height = start_height + index
                expected_size = header_size(height)
                raw = f.read(expected_size)
                if len(raw) != expected_size:
                    valid_count = index
                    break
                if not any(raw) and height <= trusted_checkpoint_end:
                    if (height + 1) % CHUNK_SIZE == 0:
                        previous_hash = self.get_hash(height)
                    valid_count = index + 1
                    received.pop(height - lookback, None)
                    continue
                try:
                    header = deserialize_header(raw, height)
                    if height > 0:
                        target = self.get_target_for_height(height, header['timestamp'], received)
                        self.verify_timestamp(header, received)
                    else:
                        target = constants.net.POW_LIMIT_LEGACY
                    self.verify_header(header, previous_hash, target)
                    previous_hash = hash_header(header)
                    received[height] = header
                    received.pop(height - lookback, None)
                    valid_count = index + 1
                except (InvalidHeader, MissingHeader, ValueError, KeyError):
                    valid_count = index
                    break
            valid_bytes = _headers_byte_length(start_height, start_height + valid_count)
            if valid_count < count:
                f.truncate(valid_bytes)
                f.flush()
                os.fsync(f.fileno())
                self._size = valid_count

    @classmethod
    def verify_header(cls, header: dict, prev_hash: str, target: int, expected_header_hash: str=None) -> None:
        _hash = hash_header(header)
        if int(header['block_height']) == 0 and _hash != constants.net.GENESIS:
            raise InvalidHeader('genesis does not match selected network')
        if expected_header_hash and expected_header_hash != _hash:
            raise InvalidHeader("hash mismatches with expected: {} vs {}".format(expected_header_hash, _hash))
        if prev_hash != header.get('prev_block_hash'):
            raise InvalidHeader("prev hash mismatch: %s vs %s" % (prev_hash, header.get('prev_block_hash')))
        bits = cls.target_to_bits(target)
        if bits != header.get('bits'):
            raise InvalidHeader("bits mismatch: %s vs %s" % (bits, header.get('bits')))
        target = cls.bits_to_target(bits)
        _pow_hash = pow_hash_header(header)
        pow_hash_as_num = int.from_bytes(bfh(_pow_hash), byteorder='big')
        if pow_hash_as_num > target:
            raise InvalidHeader(f"insufficient proof of work: {pow_hash_as_num} vs target {target}")
        height = int(header['block_height'])
        if height >= constants.net.BTG_HEIGHT:
            raw = serialize_header(header)
            n, k, personalization = _equihash_params(height)
            solution_size = _solution_size(height)
            compact, offset = _read_compact_size(raw, 140)
            if compact != solution_size or offset + compact != len(raw):
                raise InvalidHeader('malformed Equihash solution framing')
            nonce = int.from_bytes(raw[108:140], 'little')
            if not is_gbp_valid(raw[:108], nonce, raw[offset:],
                                type('Params', (), {'n': n, 'k': k, 'personalization': personalization})()):
                raise InvalidHeader('invalid Equihash proof')

    def verify_timestamp(self, header: dict, received: Optional[dict] = None) -> None:
        height = int(header['block_height'])
        times = []
        for previous_height in range(height - 1, max(-1, height - 12), -1):
            previous = (received or {}).get(previous_height)
            if previous is None:
                previous = self.read_header(previous_height)
            if previous is None:
                raise MissingHeader(previous_height)
            times.append(previous['timestamp'])
        if times and header['timestamp'] <= sorted(times)[len(times)//2]:
            raise InvalidHeader('timestamp is not greater than median time past')
        if header['timestamp'] > time.time() + constants.net.MAX_FUTURE_BLOCK_TIME:
            raise InvalidHeader('timestamp too far in the future')

    def verify_chunk(self, index: int, data: bytes) -> None:
        start_height = index * CHUNK_SIZE
        headers = split_headers(data, start_height)
        prev_hash = self.get_hash(start_height - 1)
        received = {}
        for i, raw_header in enumerate(headers):
            height = start_height + i
            try:
                expected_header_hash = self.get_hash(height)
            except MissingHeader:
                expected_header_hash = None
            header = deserialize_header(raw_header, height)
            self.verify_timestamp(header, received)
            target = self.get_target_for_height(height, header.get('timestamp'), received)
            self.verify_header(header, prev_hash, target, expected_header_hash)
            prev_hash = hash_header(header)
            received[height] = header

    @with_lock
    def path(self) -> Path:
        self._assert_storage_available()
        if self.parent is None:
            return self.bc_mgr.headers_dir / 'blockchain_headers'
        else:
            assert self.forkpoint > 0, self.forkpoint
            prev_hash = self._prev_hash.lstrip('0')
            first_hash = self._forkpoint_hash.lstrip('0')
            basename = f'fork2_{self.forkpoint}_{prev_hash}_{first_hash}'
            return self.bc_mgr.forks_dir / basename

    @with_lock
    def save_chunk(self, index: int, chunk: bytes):
        assert index >= 0, index
        chunk_within_checkpoint_region = index < len(self.checkpoints)
        # chunks in checkpoint region are the responsibility of the 'main chain'
        if chunk_within_checkpoint_region and self.parent is not None:
            main_chain = self.bc_mgr.get_best_chain()
            main_chain.save_chunk(index, chunk)
            return

        start_height = index * CHUNK_SIZE
        delta_height = start_height - self.forkpoint
        delta_bytes = self._offset(start_height) if delta_height >= 0 else -_headers_byte_length(
            start_height, self.forkpoint)
        # if this chunk contains our forkpoint, only save the part after forkpoint
        # (the part before is the responsibility of the parent)
        if delta_bytes < 0:
            headers = split_headers(chunk, start_height)
            chunk = b''.join(headers[self.forkpoint - start_height:])
            delta_bytes = 0
        truncate = not chunk_within_checkpoint_region
        self.write(chunk, delta_bytes, truncate)
        self.swap_with_parent()

    def swap_with_parent(self) -> None:
        with self.lock:
            while True:
                old_forkpoint = self.forkpoint
                if not self._swap_with_parent():
                    break
                assert self.forkpoint < old_forkpoint, 'fork promotion made no progress'

    @with_lock
    def _swap_with_parent(self) -> bool:
        """Check if this chain became stronger than its parent, and swap
        the underlying files if so. The Blockchain instances will keep
        'containing' the same headers, but their ids change and so
        they will be stored in different files."""
        if self.parent is None:
            return False
        if self.parent.get_chainwork() >= self.get_chainwork():
            return False
        self.logger.info(f"swapping {self.forkpoint} {self.parent.forkpoint}")
        forkpoint = self.forkpoint
        parent = self.parent
        parent_branch_size = parent.height() - forkpoint + 1
        parent_offset = parent._offset(forkpoint)
        assert parent_branch_size >= 0
        assert forkpoint > parent.forkpoint, (f"forkpoint of parent chain ({parent.forkpoint}) "
                                              f"should be at lower height than children's ({forkpoint})")
        child_old_id = self.get_id()
        parent_old_id = parent.get_id()
        parent_path, child_path = parent.path(), self.path()
        self.assert_headers_file_available(parent_path)
        self.assert_headers_file_available(child_path)
        demoted_hash = parent.get_hash(forkpoint) if parent_branch_size else None
        demoted_path = (self.bc_mgr.forks_dir /
                        f'fork2_{forkpoint}_{self._prev_hash.lstrip("0")}_{demoted_hash.lstrip("0")}'
                        if demoted_hash else None)
        promoted_size = forkpoint - parent.forkpoint + self._size
        # Any failure from here requires reopening the manager. The journal may
        # already be committed, so callers must not keep using the old objects
        # (connect_chunk deliberately catches I/O exceptions higher up).
        self.bc_mgr._storage_needs_recovery = True
        header_storage.promote(headers_dir=self.bc_mgr.headers_dir,
                               network=constants.net.NET_NAME,
                               parent_path=parent_path, child_path=child_path,
                               demoted_path=demoted_path, parent_offset=parent_offset)

        if parent_branch_size:
            self.parent, parent.parent = parent.parent, self
            self.forkpoint, parent.forkpoint = parent.forkpoint, forkpoint
            self._forkpoint_hash, parent._forkpoint_hash = parent._forkpoint_hash, demoted_hash
            self._prev_hash, parent._prev_hash = parent._prev_hash, self._prev_hash
            parent._size = parent_branch_size
        else:
            self.parent = parent.parent
            self.forkpoint = parent.forkpoint
            self._forkpoint_hash = parent._forkpoint_hash
            self._prev_hash = parent._prev_hash
            # Interfaces can still hold the absorbed prefix object. Its stale
            # size must never be used to append into the promoted file.
            parent._retired = True
        self._size = promoted_size
        blockchains = self.bc_mgr.blockchains
        blockchains.pop(child_old_id, None)
        blockchains.pop(parent_old_id, None)
        blockchains[self.get_id()] = self
        if parent_branch_size:
            blockchains[parent.get_id()] = parent
        self.bc_mgr._storage_needs_recovery = False
        # Siblings rooted in the inherited prefix now belong to the promoted
        # chain. This also removes references to an empty, retired parent.
        for sibling in list(blockchains.values()):
            if sibling is not parent and sibling.parent is parent and \
                    self.check_hash(sibling.forkpoint - 1, sibling._prev_hash):
                sibling.parent = self
        return True

    def get_id(self) -> str:
        return self._forkpoint_hash

    def _assert_storage_available(self) -> None:
        if getattr(self.bc_mgr, '_storage_needs_recovery', False):
            raise header_storage.HeaderStorageError('header storage interrupted; restart required')
        if self._retired:
            raise header_storage.HeaderStorageError('header branch absorbed by promotion; reselect chain')

    def assert_headers_file_available(self, path: Path):
        if path.exists():
            return
        elif not self.bc_mgr.headers_dir.exists():
            raise FileNotFoundError('Electrum headers_dir does not exist. Was it deleted while running?')
        else:
            raise FileNotFoundError('Cannot find headers file but headers_dir is there. Should be at {}'.format(path))

    @with_lock
    def write(self, data: bytes, offset: int, truncate: bool = True, *, fsync: bool = True) -> None:
        filename = self.path()
        self.assert_headers_file_available(filename)
        old_size = filename.stat().st_size
        old_count = self._size
        if truncate and offset < old_size:
            prefix_count = self._count_at_offset(offset)
            record_start = self.forkpoint + prefix_count
        elif offset == old_size:
            prefix_count = old_count
            record_start = self.forkpoint + prefix_count
        else:
            prefix_count = self._count_at_offset(offset)
            record_start = self.forkpoint + prefix_count
        appended_count = _stored_header_count(record_start, len(data))
        with open(filename, 'rb+') as f:
            if truncate and offset != filename.stat().st_size:
                f.seek(offset)
                f.truncate()
            f.seek(offset)
            f.write(data)
            if fsync:
                f.flush()
                os.fsync(f.fileno())
        if truncate:
            self._size = prefix_count + appended_count
        else:
            self._size = max(old_count, prefix_count + appended_count)

    @with_lock
    def save_header(self, header: dict) -> None:
        delta = header.get('block_height') - self.forkpoint
        data = serialize_header(header)
        # headers are only _appended_ to the end:
        assert delta == self.size(), (delta, self.size())
        assert len(data) == header_size(header['block_height'])
        # note: we don't fsync, to improve perf. losing headers at end of file is ok.
        self.write(data, self._offset(header['block_height']), fsync=False)
        self.swap_with_parent()

    @with_lock
    def read_header(self, height: int) -> Optional[dict]:
        if height < 0:
            return
        if height < self.forkpoint:
            return self.parent.read_header(height)
        if height > self.height():
            return
        delta = height - self.forkpoint
        name = self.path()
        self.assert_headers_file_available(name)
        with open(name, 'rb') as f:
            f.seek(self._offset(height))
            h = f.read(header_size(height))
            if len(h) < header_size(height):
                raise Exception('Expected to read a full header. This was only {} bytes'.format(len(h)))
        if h == bytes([0])*header_size(height):
            return None
        return deserialize_header(h, height)

    def header_at_tip(self) -> Optional[dict]:
        """Return latest header."""
        height = self.height()
        return self.read_header(height)

    def is_tip_stale(self) -> bool:
        STALE_DELAY = 8 * 60 * 60  # in seconds
        header = self.header_at_tip()
        if not header:
            return True
        # note: We check the timestamp only in the latest header.
        #       The Bitcoin consensus has a lot of leeway here:
        #       - needs to be greater than the median of the timestamps of the past 11 blocks, and
        #       - up to at most 2 hours into the future compared to local clock
        #       so there is ~2 hours of leeway in either direction
        if header['timestamp'] + STALE_DELAY < time.time():
            return True
        return False

    def get_hash(self, height: int) -> str:
        def is_height_checkpoint():
            within_cp_range = height <= constants.net.max_checkpoint()
            at_chunk_boundary = (height+1) % CHUNK_SIZE == 0
            return within_cp_range and at_chunk_boundary

        if height == -1:
            return '0000000000000000000000000000000000000000000000000000000000000000'
        elif height == 0:
            return constants.net.GENESIS
        elif is_height_checkpoint():
            index = height // CHUNK_SIZE
            h, t = self.checkpoints[index]
            return h
        else:
            header = self.read_header(height)
            if header is None:
                raise MissingHeader(height)
            return hash_header(header)

    def get_target(self, index: int) -> int:
        # compute target from chunk x, used in chunk x+1
        if constants.net.TESTNET:
            return 0
        if index == -1:
            return MAX_TARGET
        if index < len(self.checkpoints):
            h, t = self.checkpoints[index]
            return t
        # new target
        first = self.read_header(index * CHUNK_SIZE)
        last = self.read_header((index+1) * CHUNK_SIZE - 1)
        if not first or not last:
            raise MissingHeader()
        bits = last.get('bits')
        target = self.bits_to_target(bits)
        nActualTimespan = last.get('timestamp') - first.get('timestamp')
        nTargetTimespan = 14 * 24 * 60 * 60
        nActualTimespan = max(nActualTimespan, nTargetTimespan // 4)
        nActualTimespan = min(nActualTimespan, nTargetTimespan * 4)
        new_target = min(MAX_TARGET, (target * nActualTimespan) // nTargetTimespan)
        # not any target can be represented in 32 bits:
        new_target = self.bits_to_target(self.target_to_bits(new_target))
        return new_target

    def get_target_for_height(self, height: int, candidate_timestamp: Optional[int] = None,
                              headers: Optional[dict] = None) -> int:
        """BTG target required for a candidate block at ``height``."""
        def h(n):
            if n not in cache:
                cache[n] = self.read_header(n)
            result = cache[n]
            if result is None:
                raise MissingHeader(n)
            return result

        # Reuse the caller's bounded lookback without copying it for every block.
        # Reads outside that window are memoized locally, never added to it.
        cache = ChainMap({}, headers if headers is not None else {})
        interval = constants.net.POW_TARGET_TIMESPAN_LEGACY // constants.net.POW_TARGET_SPACING
        if height == 0:
            return constants.net.POW_LIMIT_LEGACY
        if height < constants.net.BTG_HEIGHT:
            previous = h(height - 1)
            if constants.net is constants.BTGRegtest:
                return self.bits_to_target(previous['bits'])
            if constants.net is constants.BTGTestnet and candidate_timestamp is not None \
                    and candidate_timestamp > previous['timestamp'] + 2 * constants.net.POW_TARGET_SPACING:
                return constants.net.POW_LIMIT_LEGACY
            if height % interval:
                if constants.net is constants.BTGTestnet and previous['bits'] == self.target_to_bits(constants.net.POW_LIMIT_LEGACY):
                    cursor = height - 2
                    while cursor >= 0 and cursor % interval != interval - 1 and \
                            h(cursor)['bits'] == self.target_to_bits(constants.net.POW_LIMIT_LEGACY):
                        cursor -= 1
                    if cursor >= 0:
                        previous = h(cursor)
                return self.bits_to_target(previous['bits'])
            first = h(height - interval)
            elapsed = max(constants.net.POW_TARGET_TIMESPAN_LEGACY // 4,
                          min(constants.net.POW_TARGET_TIMESPAN_LEGACY * 4,
                              previous['timestamp'] - first['timestamp']))
            return min(constants.net.POW_LIMIT_LEGACY,
                       self.bits_to_target(previous['bits']) * elapsed // constants.net.POW_TARGET_TIMESPAN_LEGACY)
        premine_end = constants.net.BTG_HEIGHT + constants.net.PREMINE_SIZE
        if height < premine_end:
            return constants.net.POW_LIMIT
        if height < premine_end + constants.net.DIGI_AVERAGING_WINDOW:
            return constants.net.POW_LIMIT_START
        if height < constants.net.LWMA_HEIGHT:
            last = h(height - 1)
            if constants.net is constants.BTGRegtest:
                return self.bits_to_target(last['bits'])
            if constants.net is constants.BTGTestnet and candidate_timestamp is not None \
                    and candidate_timestamp > last['timestamp'] + 2 * constants.net.POW_TARGET_SPACING:
                return constants.net.POW_LIMIT
            first = h(height - constants.net.DIGI_AVERAGING_WINDOW - 1)
            total = sum(self.bits_to_target(h(n)['bits'])
                        for n in range(height - constants.net.DIGI_AVERAGING_WINDOW, height))
            average = total // constants.net.DIGI_AVERAGING_WINDOW
            mtp_last = self._median_time_past(height - 1, cache)
            mtp_first = self._median_time_past(first['block_height'], cache)
            return _digishield_target(
                average, mtp_last - mtp_first,
                window=constants.net.DIGI_AVERAGING_WINDOW,
                spacing=constants.net.POW_TARGET_SPACING,
                max_adjust_up=constants.net.DIGI_MAX_ADJUST_UP,
                max_adjust_down=constants.net.DIGI_MAX_ADJUST_DOWN,
                pow_limit=constants.net.POW_LIMIT)
        if height < constants.net.EQUIHASH_FORK_HEIGHT:
            weight, denom = constants.net.LWMA_ADJUST_WEIGHT_LEGACY, constants.net.LWMA_MIN_DENOMINATOR_LEGACY
        elif height < constants.net.EQUIHASH_FORK_HEIGHT + constants.net.LWMA_AVERAGING_WINDOW:
            previous = h(height - 1)
            target = self.bits_to_target(previous['bits'])
            if height == constants.net.EQUIHASH_FORK_HEIGHT:
                target = min(constants.net.POW_LIMIT, target * 100)
            return target
        else:
            weight, denom = constants.net.LWMA_ADJUST_WEIGHT, constants.net.LWMA_MIN_DENOMINATOR
        if constants.net is constants.BTGRegtest:
            return self.bits_to_target(h(height - 1)['bits'])
        if constants.net is constants.BTGTestnet and candidate_timestamp is not None:
            previous = h(height - 1)
            if candidate_timestamp > previous['timestamp'] + 2 * constants.net.POW_TARGET_SPACING:
                return constants.net.POW_LIMIT
        window = constants.net.LWMA_AVERAGING_WINDOW
        total_target = 0
        weighted_time = 0
        for j, n in enumerate(range(height-window, height), 1):
            cur, prev = h(n), h(n-1)
            solve = cur['timestamp'] - prev['timestamp']
            if constants.net.LWMA_SOLVETIME_LIMITATION:
                solve = min(solve, 6 * constants.net.POW_TARGET_SPACING)
            weighted_time += solve * j
            total_target += self.bits_to_target(cur['bits']) // (weight * window * window)
        weighted_time = max(weighted_time, window * weight // denom)
        return min(constants.net.POW_LIMIT, weighted_time * total_target)

    def _median_time_past(self, height: int, cache=None) -> int:
        times = []
        for n in range(height, max(-1, height - 11), -1):
            header = (cache or {}).get(n)
            if header is None:
                header = self.read_header(n)
            if header is None:
                raise MissingHeader(n)
            times.append(header['timestamp'])
        return sorted(times)[len(times)//2]

    @classmethod
    @lru_cache(maxsize=1024)
    def bits_to_target(cls, bits: int) -> int:
        # arith_uint256::SetCompact in Bitcoin Core
        if not (0 <= bits < (1 << 32)):
            raise InvalidHeader(f"bits should be uint32. got {bits!r}")
        bitsN = (bits >> 24) & 0xff
        bitsBase = bits & 0x7fffff
        if bitsN <= 3:
            target = bitsBase >> (8 * (3-bitsN))
        else:
            target = bitsBase << (8 * (bitsN-3))
        if target != 0 and bits & 0x800000 != 0:
            # Bit number 24 (0x800000) represents the sign of N
            raise InvalidHeader("target cannot be negative")
        if (target != 0 and
                (bitsN > 34 or
                 (bitsN > 33 and bitsBase > 0xff) or
                 (bitsN > 32 and bitsBase > 0xffff))):
            raise InvalidHeader("target has overflown")
        if target and cls.target_to_bits(target) != bits:
            raise InvalidHeader('non-canonical compact target')
        return target

    @classmethod
    def target_to_bits(cls, target: int) -> int:
        # arith_uint256::GetCompact in Bitcoin Core
        # see https://github.com/bitcoin/bitcoin/blob/7fcf53f7b4524572d1d0c9a5fdc388e87eb02416/src/arith_uint256.cpp#L223
        c = target.to_bytes(length=32, byteorder='big')
        bitsN = len(c)
        while bitsN > 0 and c[0] == 0:
            c = c[1:]
            bitsN -= 1
            if len(c) < 3:
                c += b'\x00'
        bitsBase = int.from_bytes(c[:3], byteorder='big')
        if bitsBase >= 0x800000:
            bitsN += 1
            bitsBase >>= 8
        return bitsN << 24 | bitsBase

    def chainwork_of_header_at_height(self, height: int) -> int:
        """work done by single header at given height"""
        header = self.read_header(height)
        if header is None:
            raise MissingHeader(height)
        target = self.bits_to_target(header['bits'])
        return _block_work(target)

    @with_lock
    def get_chainwork(self, height=None) -> int:
        self._assert_storage_available()
        if height is None:
            height = self.height()
        if height < 0:
            return 0
        if height > self.height():
            raise MissingHeader(height)
        if height < self.forkpoint:
            return self.parent.get_chainwork(height)
        # Start at the nearest cached ancestor, usually the previous tip. A
        # forward scan from forkpoint would make single-header sync quadratic
        # even when every previous block was already in the work cache.
        earliest = max(self.forkpoint, height - _CHAINWORK_CACHE_SIZE + 1) if _CHAINWORK_CACHE else height + 1
        with closing(self._iter_local_headers(earliest, height, reverse=True)) as recent:
            for header in recent:
                block_hash = hash_header(header)
                cached = _CHAINWORK_CACHE.get(block_hash)
                if cached is not None:
                    _CHAINWORK_CACHE.move_to_end(block_hash)
                    total = cached
                    start = header['block_height'] + 1
                    break
            else:
                total = self.parent.get_chainwork(self.forkpoint - 1) if self.parent is not None else 0
                start = self.forkpoint
        for header in self._iter_local_headers(start, height):
            block_hash = hash_header(header)
            target = self.bits_to_target(header['bits'])
            total += _block_work(target)
            _CHAINWORK_CACHE[block_hash] = total
            if len(_CHAINWORK_CACHE) > _CHAINWORK_CACHE_SIZE:
                _CHAINWORK_CACHE.popitem(last=False)
        return total

    def can_connect(self, header: Optional[dict], *, check_height: bool = True) -> bool:
        if header is None:
            return False
        height = header['block_height']
        if check_height and self.height() != height - 1:
            return False
        if height == 0:
            return hash_header(header) == constants.net.GENESIS
        try:
            prev_hash = self.get_hash(height - 1)
        except Exception:
            return False
        if prev_hash != header.get('prev_block_hash'):
            return False
        try:
            target = self.get_target_for_height(height, header.get('timestamp'))
            self.verify_timestamp(header)
        except (MissingHeader, InvalidHeader):
            return False
        try:
            self.verify_header(header, prev_hash, target)
        except BaseException as e:
            return False
        return True

    def connect_chunk(self, idx: int, data: bytes) -> bool:
        assert idx >= 0, idx
        try:
            self.verify_chunk(idx, data)
            self.save_chunk(idx, data)
            return True
        except BaseException as e:
            self.logger.info(f'verify_chunk idx {idx} failed: {repr(e)}')
            return False

    def get_checkpoints(self):
        # for each chunk, store the hash of the last block and the target after the chunk
        cp = []
        n = self.height() // CHUNK_SIZE
        for index in range(n):
            h = self.get_hash((index+1) * CHUNK_SIZE -1)
            target = self.get_target(index)
            cp.append((h, target))
        return cp
