"""Extract height/timestamp/nBits rows from retained BTG Core block archives.

The source archives are external, read-only evidence. This utility emits only the
small contextual header fields needed by tests; it never copies block payloads.
"""
import argparse
from collections.abc import Collection
import json
import struct
from pathlib import Path


MAIN_MAGIC = bytes.fromhex('e1476d44')
BTG_HEIGHT = 491407


def extract(path: Path, first_height: int,
            wanted: Collection[int]) -> dict[int, dict[str, int]]:
    result = {}
    size = path.stat().st_size
    with path.open('rb') as f:
        offset = 0
        index = 0
        while offset < size:
            f.seek(offset)
            frame = f.read(8)
            if len(frame) != 8 or frame[:4] != MAIN_MAGIC:
                raise ValueError(f'invalid mainnet frame at byte {offset}')
            block_size = struct.unpack_from('<I', frame, 4)[0]
            height = first_height + index
            # Core's block-file CBlockHeader has the 140-byte BTG wrapper even
            # for Bitcoin-hash-era blocks; the canonical hash reconstructs 80 bytes.
            header_len = 140
            header = f.read(header_len)
            if len(header) != header_len or offset + 8 + block_size > size:
                raise ValueError(f'truncated block at height {height}')
            if height >= BTG_HEIGHT:
                encoded_height = struct.unpack_from('<I', header, 68)[0]
                if encoded_height != height:
                    raise ValueError(f'height marker mismatch at {height}: {encoded_height}')
            else:
                encoded_height = struct.unpack_from('<I', header, 68)[0]
                if encoded_height != 0:
                    raise ValueError(f'legacy header has nonzero wrapper height at {height}')
            timestamp, bits = struct.unpack_from('<II', header, 100)
            if height in wanted:
                result[height] = {'height': height, 'block_height': height,
                                  'timestamp': timestamp, 'bits': bits}
            offset += 8 + block_size
            index += 1
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--archive-root', type=Path, required=True,
                        help='read-only btg-core31/fixtures-archive directory')
    parser.add_argument('--testnet-archive', type=Path, required=True,
                        help='read-only btg-core31/evidence/history-readiness/testnet-v3-archive-02')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.archive_root
    specs = (
        ('mainnet-prefix491407-group01/mainnet-489363-491407-01/height-ordered.dat',
         489363, range(491395, 491408)),
        ('mainnet-premine499437-01/mainnet-491408-499437-01/height-ordered.dat',
         491408, range(491408, 491409)),
        ('mainnet-premine499437-01/mainnet-491408-499437-01/height-ordered.dat',
         491408, range(499396, 499438)),
        ('mainnet-prefix536245-group01/mainnet-531065-536245-01/height-ordered.dat',
         531065, range(536154, 536246)),
    )
    headers = {}
    for relative, first_height, wanted in specs:
        headers.update(extract(root / relative, first_height, wanted))

    # Independent context for the last Bitcoin-style retarget before BTG's
    # fork, and for steady-state post-fork LWMA. Only the required predecessor
    # rows and each candidate's own on-chain nBits are retained.
    contextual_vectors = {
        'Bitcoin-era 2016-block retarget': {
            'archive': ('mainnet-prefix491407-group01/mainnet-486952-489362-01/height-ordered.dat',
                        486952, {487872}),
            'candidate_archive': ('mainnet-prefix491407-group01/mainnet-489363-491407-01/height-ordered.dat',
                                  489363, {489887, 489888}),
            'heights': (489888,),
        },
        'steady-state LWMA': {
            'archive': ('mainnet-prefix956795-group01/mainnet-536246-828268-01/height-ordered.dat',
                        536246, set()),
            'heights': (536246, 540000, 550000),
        },
    }
    contextual_rows = {}
    for spec in contextual_vectors.values():
        relative, first_height, wanted = spec['archive']
        contextual_rows.update(extract(root / relative, first_height, wanted))
        if 'candidate_archive' in spec:
            relative, first_height, wanted = spec['candidate_archive']
            contextual_rows.update(extract(root / relative, first_height, wanted))
        else:
            # LWMA uses the prior 45 solve times, so retain each candidate's
            # candidate-46 through candidate-1 context as well as its header.
            wanted = set()
            for height in spec['heights']:
                wanted.update(range(height - 46, height + 1))
            contextual_rows.update(extract(root / relative, first_height, wanted))
    # The first steady-state candidate's predecessor window begins in the
    # preceding retained archive, already extracted above for the DAA boundary
    # vectors.
    contextual_rows.update({height: headers[height]
                            for height in range(536200, 536246)})

    required = {487872, 489887, 489888}
    for height in (536246, 540000, 550000):
        required.update(range(height - 46, height + 1))
    missing_context = required - contextual_rows.keys()
    if missing_context:
        raise ValueError(f'missing contextual header rows: {sorted(missing_context)}')

    contextual_output = {
        'network': 'BTG mainnet',
        'pinned_core': 'BTCGPU-21.3-asmap@4ca55feaad7958d24593f0980aca20784eb54ebc',
        'source_archives': [
            {'path': 'mainnet-prefix491407-group01/mainnet-486952-489362-01/height-ordered.dat',
             'sha256': 'bc4501bd1ace7129224075ea30099edc17c0d63217ad12001f34d0ffc447857c'},
            {'path': 'mainnet-prefix491407-group01/mainnet-489363-491407-01/height-ordered.dat',
             'sha256': 'd6d2cc41b36c464d1b577c4c1d227d184882c7b46386b5d953de38543748d458'},
            {'path': 'mainnet-prefix536245-group01/mainnet-531065-536245-01/height-ordered.dat',
             'sha256': '86892c4eb5e2a6e8bc830b10bbfa0e154c5d1a144700c15d57a02d78d91c1601'},
            {'path': 'mainnet-prefix956795-group01/mainnet-536246-828268-01/height-ordered.dat',
             'sha256': '5f611b2cef7b0e16c7f1071965ca16365a350f52fd17d1ca1d82a69f1b8f1bc0'},
        ],
        'vectors': [],
    }
    for height, label in ((489888, 'Bitcoin-era retarget'),
                          (536246, 'post-transition LWMA'),
                          (540000, 'steady-state LWMA'),
                          (550000, 'steady-state LWMA')):
        row = contextual_rows[height]
        contextual_output['vectors'].append({
            'height': height, 'timestamp': row['timestamp'],
            'expected_nbits': row['bits'], 'rule': label,
        })
    contextual_output['rows'] = [contextual_rows[h] for h in sorted(contextual_rows)]
    (args.output.parent / 'mainnet-boundary-context.json').write_text(
        json.dumps(contextual_output, indent=2) + '\n', encoding='ascii')
    target_heights = (491406, 491407, 491408, 499406, 499407, 499436, 499437,
                      536199, 536200, 536244, 536245)
    missing = set(target_heights) - headers.keys()
    if missing:
        raise ValueError(f'missing vector heights: {sorted(missing)}')
    output = {
        'network': 'BTG mainnet',
        'pinned_core': 'BTCGPU-21.3-asmap@4ca55feaad7958d24593f0980aca20784eb54ebc',
        'core_replay_evidence': {
            '491407': 'm5-mainnet-replay491407-01.log sha256:d94833e2ea79d2143174c0a7cea05775f0cd06dcb60bf3dd06f15a232b45eb4e',
            '499437': 'm5-mainnet-replay499437-01.log sha256:ee45c80ea3a56887756e664556776bdebc7d9cf8928e9fef3ea09d1db9ec2cda',
            '536245': 'm5-mainnet-replay536245-01.log sha256:7de2c26f00a44dcb19295a60c55614a979a349305ed1c6cb850d1eef12e495d3',
        },
        'archive_sources': [
            'mainnet-prefix491407-group01/mainnet-489363-491407-01/height-ordered.dat sha256:d6d2cc41b36c464d1b577c4c1d227d184882c7b46386b5d953de38543748d458',
            'mainnet-premine499437-01/mainnet-491408-499437-01/height-ordered.dat sha256:57de431118c3fff241d3dc8c12e5f179fc4ba95d2939a9094b06f0075fd8ea19',
            'mainnet-prefix536245-group01/mainnet-531065-536245-01/height-ordered.dat sha256:86892c4eb5e2a6e8bc830b10bbfa0e154c5d1a144700c15d57a02d78d91c1601',
        ],
        'rows': [headers[h] for h in sorted(headers)],
        'vectors': [{'height': h, 'timestamp': headers[h]['timestamp'],
                     'expected_nbits': headers[h]['bits']} for h in target_heights],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + '\n', encoding='ascii')

    testnet_heights = (50, 51, 6047, 6048, 6049, 14299, 14300, 14301, 14345, 14346)
    testnet_rows = []
    for height in testnet_heights:
        matches = list(args.testnet_archive.glob(f'header-{height}-*.hex'))
        if len(matches) != 1:
            raise ValueError(f'expected one retained Testnet v3 header at {height}')
        raw = bytes.fromhex(matches[0].read_text(encoding='ascii').strip())
        if len(raw) < 141 or struct.unpack_from('<I', raw, 68)[0] != height:
            raise ValueError(f'invalid retained Testnet v3 header at {height}')
        timestamp, bits = struct.unpack_from('<II', raw, 100)
        testnet_rows.append({'height': height, 'block_height': height,
                             'timestamp': timestamp, 'bits': bits})
    testnet_output = {
        'network': 'BTG Testnet v3',
        'rows': testnet_rows,
        'provenance': ('Retained real headers from btg-core31/evidence/history-readiness/'
                       'testnet-v3-archive-02; inspection.json '
                       'sha256:c542c3b5724563cd8cb2997c45292e2ed2c1cbe20d71c1af98845f8b55253ef0.'),
    }
    (args.output.parent / 'testnet-context.json').write_text(
        json.dumps(testnet_output, indent=2) + '\n', encoding='ascii')


if __name__ == '__main__':
    main()
