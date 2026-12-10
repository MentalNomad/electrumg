# BTG contextual DAA vectors

The mainnet compact fixtures retain only height, timestamp, and `nBits` fields
from real BTG headers. They do not claim that the Python implementation produced
the expected values: the expected `nBits` values are copied from retained
BTG Core block/header archives, and the accompanying Core replay records say
that the source continuations reached `CLOSED FULL PASS`.

`mainnet-context.json` records the pinned reference
`BTCGPU-21.3-asmap@4ca55feaad7958d24593f0980aca20784eb54ebc`, the source archive
paths and SHA-256 hashes, and the replay-log SHA-256 hashes. The retained
histories are bounded ranges, not a claim that the entire chain was replayed
from genesis. `testnet-context.json` contains sparse real Testnet v3 headers;
its provenance points to the retained inspection record. Sparse samples test
the strict two-spacing minimum-difficulty exception and deliberately fail
closed when ordinary LWMA context is unavailable.

The mainnet expected `nBits` boundary vectors are:

| Height | Expected `nBits` |
| ---: | ---: |
| 491406 | `0x1800eb30` |
| 491407 | `0x1f07ffff` |
| 491408 | `0x1f07ffff` |
| 499406 | `0x1f07ffff` |
| 499407 | `0x1d0fffff` |
| 499436 | `0x1d0fffff` |
| 499437 | `0x1d0d70a2` |
| 536199 | `0x1c6751bd` |
| 536200 | `0x1d285bed` |
| 536244 | `0x1d285bed` |
| 536245 | `0x1d08e69c` |

The test suite also has independent integer-rounding cases for DigiShield's
divide-then-multiply order and a malformed compact-target negative case.

`mainnet-boundary-context.json` adds a Bitcoin-era retarget candidate at
489888, with the exact prior retarget anchor at 487872 and predecessor at
489887, plus retained-header `nBits` vectors at 536246, 540000, and 550000
for the mainnet's steady-state LWMA. Those compact rows are extracted directly
from the listed height-ordered BTG Core archives; the file records each source
archive SHA-256 and the pinned Core revision. The first two archive copies are
also covered by the retained `independent-mainnet-fork489362-13.py` readback
record; the later range comes from `mainnet-536246-828268-01`. Expectations
are the actual candidate header `nBits` fields, independent of the wallet's
target calculation.
The preceding `mainnet-531065-536245-01` archive supplies the 46 context rows
at 536200 through 536245 used by the first steady-state candidate; its hash
is listed alongside the later archive in the boundary fixture and generator.

`testnet-lwma-context.json` adds 48 consecutive full Testnet v3 header frames,
heights 14299 through 14346, extracted read-only from the retained original
Core `blk00000.dat` whose SHA-256 is recorded in the fixture. Its archived
inspection establishes a single 107750-header ancestry with no missing
heights or parents, but explicitly did not run Equihash or contextual DAA.
The regression takes expected `nBits` directly from those raw header bytes and
checks each successor from 14300 through 14346 against the wallet target
calculation, in addition to hash linkage, PoW, and Equihash proofs. The
steady-state branch starts at 14345, whose historical timestamp takes the
delayed minimum-difficulty exception. At exactly two spacings it instead
calculates `nBits` `0x1f02c010`, independently checked against Core's arithmetic.
Height 14346 is the first ordinary LWMA calculation in this segment, with
retained `nBits` `0x1f04c812`. This is useful historical coverage, but it is
not a fresh pinned-Core21 replay or a live public endpoint observation; those
independent sources were unavailable in this bounded task.

To regenerate the fixtures when the read-only archives are available:

```powershell
python tests/data/btg-daa/generate_vectors.py `
  --archive-root <mainnet-archive> `
  --testnet-archive <testnetv3-archive> `
  --output tests/data/btg-daa/mainnet-context.json
```

The generator streams block framing and copies no block payloads. These
generated fields are intentionally small so the test repository does not
embed full archival blocks.
