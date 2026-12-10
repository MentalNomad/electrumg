# BTG SPV fixtures

`testnet-v3-height-6047.hex` and `testnet-v3-height-6048-single-tx.json` come
from the retained BTG Core testnet-v3 block archive documented in the JSON
provenance. Height 6048 is a real one-transaction block, so the Merkle branch
for position zero is empty and its transaction ID equals the header root.
Height 6048 is stored using the BTG variable-size 200,9 header encoding.
The parent header is copied from
`header-6047-00019d599421235e-record6048.hex` (SHA-256
`2e451f9c60df1acea27a40543e476c46148dfb71461492524d63a721d60945a6`).

The regression test checks the retained parent/child linkage, each header's
proof of work (including the Equihash proof), then checks the transaction
proof against the child header. It is a focused proof/header test, not a replay
of the full Testnet v3 difficulty history or an assertion about live-server
behavior.
