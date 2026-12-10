# This class batches outgoing payments and incoming utxo sweeps.
# It ensures that we do not send a payment twice.
#
# Explanation of the problem:
# Suppose we are asked to send two payments: first o1, and then o2.
# We replace tx1(o1) (that pays to o1) with tx1'(o1,o2), that pays to o1 and o2.
# tx1 and tx1' use the same inputs, so they cannot both be mined in the same blockchain.
# If tx1 is mined instead of tx1', we now need to pay o2, so we will broadcast a new transaction tx2(o2).
# However, tx1 may be removed from the blockchain, due to a reorg, and a chain with tx1' can become the valid one.
# In that case, we might pay o2 twice: with tx1' and with tx2
#
# The following code prevents that by making tx2 a child of tx1.
# This is denoted by tx2(tx1|o2).
#
# Example:
#
# output 1:     tx1(o1) ---------------
#                                      \
# output 2:     tx1'(o1,o2)-------      ----> tx2(tx1|o2) ------
#                                 \     \                       \
# output 3:     tx1''(o1,o2,o3)    \     ---> tx2'(tx1|o2,o3)    ---->  tx3(tx2|o3)  (if tx2 is mined)
#                                   \
#                                    -------------------------------->  tx3(tx1'|o3) (if tx1' is mined)
#
# In the above example, we have to make 3 payments.
# Suppose we have broadcast tx1, tx1' and tx1''
#  - if tx1 gets mined, we broadcast: tx2'(tx1|o2,o3)
#  - if tx1' gets mined, we broadcast tx3(tx1'|o3)
#
# Note that there are two possible execution paths that may lead to the creation of tx3:
#   - as a child of tx2
#   - as a child of tx1'
#
# A batch is a set of incompatible txs, such as [tx1, tx1', tx1''].
# Note that we do not persist older batches. We only persist the current batch in self.batch_txids.
# Thus, if we need to broadcast tx2 or tx2', then self.batch_txids is reset, and the old batch is forgotten.
#
# If we cannot RBF a transaction (because the server returns an error), then we create a new batch,
# as if the transaction had been mined.
#   if cannot_rbf(tx1)  -> broadcast tx2(tx1,o2). The new base is now tx2(tx,o2)
#   if cannot_rbf(tx1') -> broadcast tx3(tx1'|o3)
#
#
# Notes:
#
# 1. CPFP:
# When a batch is forgotten but not mined (because the server returned an error), we no longer bump its fee.
# However, the current code does not treat the next batch as a CPFP when computing the fee.
#
# 2. Reorgs:
# This code does not guarantee that a payment or a sweep will happen.
# This is fine for sweeps; it is the responsibility of the caller (lnwatcher) to add them again.
# To make payments reorg-safe, we would need to persist more data and redo failed payments.
#
# 3. batch_payments and batch_inputs are not persisted.
# In the case of sweeps, lnwatcher ensures that SweepInfo is added again after a client restart.
# In order to generalize that logic to payments, callers would need to pass a unique ID along with
# the payment output, so that we can prevent paying twice.
#
# - nLocktime/CLTV values (bip-65) and nSequence/CSV values (bip-112) are either explicitly
#   or implicitly block-height-based everywhere in this file.
#   SCRIPT execution fails on height vs timestamp confusion, and
#   it is not safe to do naive integer comparison between these values without establishing type.
#   TODO review this is correct, and add checks.
#    nLocktime/CLTV usage in particular seems dangerously *implicit* for being block-heights

import asyncio
import threading
import copy
import uuid
from typing import Dict, Sequence, Optional, TYPE_CHECKING, Mapping, Set, List, Tuple

from aiorpcx import run_in_thread

from . import util
from .bitcoin import dust_threshold
from .logging import Logger
from .util import log_exceptions, NotEnoughFunds, BelowDustLimit, NoDynamicFeeEstimates, OldTaskGroup
from .transaction import PartialTransaction, PartialTxOutput, Transaction, TxOutpoint, PartialTxInput
from .address_synchronizer import TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE
from .lnsweep import SweepInfo
from .json_db import locked, StoredDict
from .fee_policy import FeePolicy
from . import constants

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet


class TxBatchFailure(Exception): pass


class TxBatcher(Logger):

    SLEEP_INTERVAL = 1

    def __init__(self, wallet: 'Abstract_Wallet'):
        Logger.__init__(self)
        self.lock = threading.RLock()
        self.storage = wallet.db.get_stored_item("tx_batches", {})
        self.tx_batches = {}  # type: Dict[str, TxBatch]
        self.wallet = wallet
        for key, item_storage in self.storage.items():
            self.tx_batches[key] = TxBatch(self.wallet, item_storage, batch_key=key)
        self._legacy_htlcs = {}  # type: Dict[TxOutpoint, Tuple[SweepInfo, Optional[str], Optional[int]]]
        self.taskgroup = None  # type: Optional[OldTaskGroup]
        self.password_future = None  # type: Optional[asyncio.Future[Optional[str]]]

    @locked
    def add_payment_output(self, key: str, output: 'PartialTxOutput') -> None:
        batch = self._maybe_create_new_batch(key, fee_policy_name=key)
        batch.add_payment_output(output)

    @locked
    def add_sweep_input(
        self, key: str, sweep_info: 'SweepInfo', *,
        lightning_channel_id: Optional[str] = None, lightning_capacity: Optional[int] = None,
    ) -> bool:
        """Can raise BelowDustLimit or NoDynamicFeeEstimates."""
        if sweep_info.txin and sweep_info.txout:
            # detect legacy htlc using name and csv delay
            if sweep_info.name in ['received-htlc', 'offered-htlc'] and sweep_info.csv_delay == 0:
                if sweep_info.txin.prevout not in self._legacy_htlcs:
                    self.logger.info(f'received {sweep_info.name}')
                    self._legacy_htlcs[sweep_info.txin.prevout] = (
                        sweep_info, lightning_channel_id, lightning_capacity)
                # The legacy HTLC scheduler owns this deferred standalone spend;
                # the batched sweep replay has not accepted it yet.
                return False
        fee_policy_name = key
        if not sweep_info.can_be_batched:
            # create a batch only for that input
            key = sweep_info.txin.prevout.to_str()
        if lightning_channel_id and self._is_btg_network():
            # Keep recovery fees attributable to one channel per transaction.
            suffix = '' if sweep_info.can_be_batched else ':' + sweep_info.txin.prevout.to_str()
            key = f'lnwatcher:{lightning_channel_id}{suffix}'
        batch = self._maybe_create_new_batch(key, fee_policy_name)
        if lightning_channel_id and self._is_btg_network():
            batch.set_lightning_fee_budget(lightning_channel_id, lightning_capacity)
        return batch.add_sweep_input(sweep_info)

    @staticmethod
    def _is_btg_network() -> bool:
        return getattr(constants.net, 'NET_NAME', '').startswith('btg_')

    @staticmethod
    def lightning_fee_cap(capacity: Optional[int]) -> int:
        if type(capacity) is not int or capacity <= 0:
            return 0
        return min(10_000, capacity // 100)

    @staticmethod
    def _copy_lightning_fee_entry(entry: Mapping) -> dict:
        copied = dict(entry)
        for field in ('pending', 'outpoints', 'txids', 'candidate_inputs', 'settled'):
            value = copied.get(field, {})
            if isinstance(value, dict):
                if field == 'pending':
                    copied[field] = dict(value)
                elif field == 'candidate_inputs':
                    copied[field] = {
                        batch_id: {
                            txid: list(inputs) if isinstance(inputs, (list, tuple)) else []
                            for txid, inputs in candidates.items()
                        } if isinstance(candidates, dict) else {}
                        for batch_id, candidates in value.items()
                    }
                elif field == 'settled':
                    copied[field] = {
                        batch_id: {
                            **record,
                            'outpoints': (list(record.get('outpoints'))
                                          if isinstance(record.get('outpoints'), (list, tuple))
                                          else record.get('outpoints')),
                        } if isinstance(record, dict) else record
                        for batch_id, record in value.items()
                    }
                else:
                    copied[field] = {
                        key: list(ids) if isinstance(ids, (list, tuple)) else [ids]
                        for key, ids in value.items()
                    }
        return copied

    def reserve_lightning_fee(
        self, channel_id: str, batch_id: str, fee: int, cap: int, *,
        replacement: bool = False, outpoints: Sequence[str] = (), txid: Optional[str] = None,
        candidate_inputs: Sequence[str] = (), prior_txids: Optional[Sequence[str]] = None,
    ) -> bool:
        """Persist a fee reservation before signing; reorgs never refund it."""
        if not self._is_btg_network():
            return True
        if type(fee) is not int or fee < 0 or type(cap) is not int or cap <= 0:
            self.logger.error(f'invalid Lightning fee reservation: {fee=} {cap=}')
            return False
        if not isinstance(txid, str) or not txid:
            self.logger.error(
                f'refusing Lightning fee reservation without a stable transaction ID for {batch_id}')
            return False
        with self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            entry = self._copy_lightning_fee_entry(
                budgets.get(channel_id, {'spent': 0, 'pending': {}}))
            pending = entry.get('pending', {})
            if pending is None:
                pending = {}
            if not isinstance(pending, dict):
                pending = {'legacy-unknown': pending}
            if any(type(value) is not int or value < 0 for value in pending.values()):
                self.logger.error(f'malformed Lightning fee reservations for {channel_id}; rejecting recovery')
                return False
            spent = entry.get('spent', 0)
            if type(spent) is not int or spent < 0:
                self.logger.error(f'malformed Lightning fee total for {channel_id}; rejecting recovery')
                return False
            reorg_reserve = entry.get('reorg_reserve', 0)
            if type(reorg_reserve) is not int or reorg_reserve < 0:
                self.logger.error(f'malformed Lightning reorg reserve for {channel_id}; rejecting recovery')
                return False
            previous = pending.get(batch_id, 0)
            if batch_id in pending and not replacement:
                self.logger.error(f'refusing to reuse Lightning fee batch id {batch_id}')
                return False
            reserved_txids = entry.get('txids', {})
            prior_batch_txids = reserved_txids.get(batch_id, []) if isinstance(reserved_txids, dict) else []
            if isinstance(prior_batch_txids, str):
                prior_batch_txids = [prior_batch_txids]
            if not isinstance(prior_batch_txids, (list, tuple)):
                self.logger.error(f'malformed Lightning txid history for {batch_id}; rejecting replacement')
                return False
            if replacement and prior_batch_txids and prior_txids is None:
                self.logger.error('refusing Lightning replacement without explicit prior transaction IDs')
                return False
            # A reservation is a shared high-water allowance only for a chain
            # of mutually conflicting transactions.  Missing legacy input
            # metadata fails closed when signed prior transactions are named.
            candidate_sets = entry.get('candidate_inputs', {})
            batch_candidates = (candidate_sets.get(batch_id, {})
                                if isinstance(candidate_sets, dict) else {})
            if replacement and (prior_txids or prior_batch_txids or batch_candidates):
                if not isinstance(candidate_sets, dict) or not isinstance(batch_candidates, dict):
                    return False
                current_inputs = set(candidate_inputs)
                if not current_inputs:
                    self.logger.error('refusing Lightning replacement without candidate inputs')
                    return False
                # Include every reservation candidate, even if the process
                # crashed after persisting it but before TxBatch.txids was
                # updated. Such a candidate might have reached signing or
                # broadcasting, so only an input-conflicting retry may reuse
                # its fee allowance.
                known_prior_txids = (set(prior_txids or ()) | set(prior_batch_txids)
                                     | set(batch_candidates))
                for prior_txid in known_prior_txids:
                    prior_inputs = batch_candidates.get(prior_txid)
                    if not isinstance(prior_inputs, (list, tuple)) or not prior_inputs:
                        self.logger.error(
                            f'refusing Lightning replacement with unknown inputs for {prior_txid}')
                        return False
                    if not current_inputs.intersection(prior_inputs):
                        self.logger.error(
                            f'refusing disjoint Lightning replacement of {prior_txid}')
                        return False
            next_pending = max(previous, fee) if replacement else fee
            if spent + reorg_reserve + sum(pending.values()) - previous + next_pending > cap:
                self.logger.warning(
                    f'Lightning recovery fee budget exceeded for {channel_id}: '
                    f"{spent} + {reorg_reserve} + {sum(pending.values()) - previous} "
                    f"+ {next_pending} > {cap} sat")
                return False
            pending[batch_id] = next_pending
            entry['pending'] = pending
            confirmed_by = entry.setdefault('outpoints', {})
            for outpoint in outpoints:
                batch_ids = confirmed_by.get(outpoint, [])
                if isinstance(batch_ids, str):
                    batch_ids = [batch_ids]
                if batch_id not in batch_ids:
                    batch_ids.append(batch_id)
                confirmed_by[outpoint] = batch_ids
            if txid:
                reserved_txids = entry.setdefault('txids', {})
                batch_txids = reserved_txids.setdefault(batch_id, [])
                if txid not in batch_txids:
                    batch_txids.append(txid)
                candidates = entry.setdefault('candidate_inputs', {})
                batch_candidates = candidates.setdefault(batch_id, {})
                batch_candidates[txid] = sorted(set(candidate_inputs))
            budgets[channel_id] = entry
            return True

    def get_lightning_fee_reservation_snapshot(
        self, channel_id: str, batch_id: str, outpoints: Sequence[str],
    ) -> Tuple[Optional[int], Dict[str, list[str]], list[str]]:
        with self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            entry = budgets.get(channel_id, {})
            pending = entry.get('pending', {})
            if not isinstance(pending, dict):
                pending = {}
            confirmed_by = entry.get('outpoints', {})
            if not isinstance(confirmed_by, dict):
                confirmed_by = {}
            previous_outpoints = {}
            for outpoint in outpoints:
                batch_ids = confirmed_by.get(outpoint, [])
                if isinstance(batch_ids, str):
                    batch_ids = [batch_ids]
                previous_outpoints[outpoint] = list(batch_ids)
            txids = entry.get('txids', {})
            previous_txids = txids.get(batch_id, []) if isinstance(txids, dict) else []
            return pending.get(batch_id), previous_outpoints, list(previous_txids)

    def release_lightning_fee_reservation(
        self, channel_id: str, batch_id: str, *,
        previous_fee: Optional[int], previous_outpoints: Dict[str, list[str]],
        previous_txids: Sequence[str],
    ) -> None:
        """Undo only a tentative reservation after signing failed pre-broadcast."""
        if not self._is_btg_network():
            return
        with self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            raw_entry = budgets.get(channel_id)
            if not raw_entry:
                return
            entry = self._copy_lightning_fee_entry(raw_entry)
            pending = entry.get('pending', {})
            if not isinstance(pending, dict):
                return
            if previous_fee is None:
                pending.pop(batch_id, None)
            else:
                pending[batch_id] = previous_fee
            entry['pending'] = pending
            confirmed_by = entry.get('outpoints', {})
            if isinstance(confirmed_by, dict):
                for outpoint, previous_batch_ids in previous_outpoints.items():
                    current_batch_ids = confirmed_by.get(outpoint, [])
                    if batch_id not in current_batch_ids:
                        continue
                    if previous_batch_ids:
                        confirmed_by[outpoint] = list(previous_batch_ids)
                    else:
                        confirmed_by.pop(outpoint, None)
                entry['outpoints'] = confirmed_by
            reserved_txids = entry.get('txids', {})
            if isinstance(reserved_txids, dict):
                if previous_txids:
                    reserved_txids[batch_id] = list(previous_txids)
                else:
                    reserved_txids.pop(batch_id, None)
                entry['txids'] = reserved_txids
            candidates = entry.get('candidate_inputs', {})
            if isinstance(candidates, dict):
                if previous_fee is None:
                    candidates.pop(batch_id, None)
                elif isinstance(candidates.get(batch_id), dict):
                    candidates[batch_id] = {
                        txid: inputs for txid, inputs in candidates[batch_id].items()
                        if txid in previous_txids
                    }
                entry['candidate_inputs'] = candidates
            budgets[channel_id] = entry

    def finalize_lightning_fee_batch(
        self, channel_id: str, batch_id: str, *, actual_fee: Optional[int], txid: str,
    ) -> None:
        if not self._is_btg_network():
            return
        with self.wallet.adb.lock, self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            raw_entry = budgets.get(channel_id)
            if not raw_entry:
                return
            entry = self._copy_lightning_fee_entry(raw_entry)
            spent = entry.get('spent', 0)
            if type(spent) is not int or spent < 0:
                self.logger.error(f'malformed Lightning fee total for {channel_id}; retaining reservation')
                return
            reorg_reserve = entry.get('reorg_reserve', 0)
            if type(reorg_reserve) is not int or reorg_reserve < 0:
                self.logger.error(f'malformed Lightning reorg reserve for {channel_id}; retaining reservation')
                return
            pending = entry.get('pending', {})
            if not isinstance(pending, dict):
                pending = {'legacy-unknown': pending}
            if any(type(value) is not int or value < 0 for value in pending.values()):
                self.logger.error(f'malformed Lightning fee reservations for {channel_id}; retaining reservation')
                return
            reserved_fee = pending.get(batch_id)
            if reserved_fee is None or actual_fee is None:
                # We cannot prove the actual miner fee, so retain the full
                # reservation and keep it counted against the channel cap.
                return
            reserved_txids = entry.get('txids', {})
            batch_txids = reserved_txids.get(batch_id, []) if isinstance(reserved_txids, dict) else None
            if isinstance(batch_txids, str):
                batch_txids = [batch_txids]
            if not isinstance(batch_txids, (list, tuple)) or txid not in batch_txids:
                return
            if type(actual_fee) is not int or actual_fee < 0 or actual_fee > reserved_fee:
                self.logger.error(
                    f'invalid confirmed Lightning fee for {channel_id}: '
                    f'{actual_fee=} {reserved_fee=}; retaining reservation')
                return
            # Preserve a durable, exact-transaction proof for the crash window
            # between fee settlement and TxBatch deletion. A positive server
            # height is insufficient; AddressDB must report SPV confirmation.
            tx_mined_status = self.wallet.adb.get_tx_height(txid)
            confirmation_height = tx_mined_status.height()
            if tx_mined_status.conf <= 0 or confirmation_height <= 0:
                self.logger.warning(
                    f'refusing to settle unconfirmed Lightning transaction {txid}')
                return
            settled = entry.get('settled', {})
            if not isinstance(settled, dict):
                self.logger.error(f'malformed Lightning settlement proof for {channel_id}; retaining reservation')
                return
            raw_outpoints = entry.get('outpoints', {})
            if not isinstance(raw_outpoints, dict):
                self.logger.error(f'malformed Lightning outpoint proof for {channel_id}; retaining reservation')
                return
            batch_outpoints = []
            for outpoint, batch_ids in raw_outpoints.items():
                if isinstance(batch_ids, str):
                    batch_ids = [batch_ids]
                if not isinstance(batch_ids, (list, tuple)):
                    self.logger.error(f'malformed Lightning outpoint proof for {channel_id}; retaining reservation')
                    return
                if batch_id in batch_ids:
                    batch_outpoints.append(outpoint)
            if not batch_outpoints:
                self.logger.error(f'missing Lightning outpoint proof for {batch_id}; retaining reservation')
                return
            candidate_sets = entry.get('candidate_inputs', {})
            batch_candidates = (candidate_sets.get(batch_id, {})
                                if isinstance(candidate_sets, dict) else {})
            candidate_outpoints = (batch_candidates.get(txid)
                                   if isinstance(batch_candidates, dict) else None)
            if (not isinstance(candidate_outpoints, (list, tuple))
                    or not candidate_outpoints
                    or any(not isinstance(outpoint, str) or not outpoint
                           for outpoint in candidate_outpoints)):
                self.logger.error(f'missing candidate input proof for {txid}; retaining reservation')
                return
            settlement_outpoints = set(batch_outpoints).intersection(candidate_outpoints)
            confirmed_tx = self.wallet.adb.get_transaction(txid)
            if confirmed_tx is None:
                self.logger.error(f'missing confirmed Lightning transaction {txid}; retaining reservation')
                return
            confirmed_outpoints = {
                txin.prevout.to_str() for txin in confirmed_tx.inputs()
            }
            if not settlement_outpoints or not settlement_outpoints.issubset(confirmed_outpoints):
                self.logger.error(f'confirmed transaction {txid} does not prove reserved inputs; retaining reservation')
                return
            settled[batch_id] = {
                'txid': txid,
                'height': confirmation_height,
                'outpoints': sorted(settlement_outpoints),
            }
            pending.pop(batch_id)
            entry['spent'] = spent + actual_fee
            # Keep the signed RBF high-water allowance after confirmation:
            # a reorg could select a more expensive replacement than the one
            # currently mined, while independent later sweeps may also confirm.
            entry['reorg_reserve'] = reorg_reserve + reserved_fee - actual_fee
            entry['pending'] = pending
            entry['settled'] = settled
            remaining_outpoints = {}
            for outpoint, batch_ids in entry.get('outpoints', {}).items():
                if isinstance(batch_ids, str):
                    batch_ids = [batch_ids]
                remaining = [other_id for other_id in batch_ids if other_id != batch_id]
                if remaining:
                    remaining_outpoints[outpoint] = remaining
            entry['outpoints'] = remaining_outpoints
            reserved_txids = entry.get('txids', {})
            if isinstance(reserved_txids, dict):
                reserved_txids.pop(batch_id, None)
                entry['txids'] = reserved_txids
            candidates = entry.get('candidate_inputs', {})
            if isinstance(candidates, dict):
                candidates.pop(batch_id, None)
                entry['candidate_inputs'] = candidates
            budgets[channel_id] = entry
            for batch in self.tx_batches.values():
                if (batch._lightning_budget_id != channel_id
                        or batch._lightning_fee_batch_id != batch_id):
                    continue
                settlement_ids = batch.storage.get('lightning_settled_batch_ids', [])
                if (not isinstance(settlement_ids, list)
                        or any(not isinstance(settled_id, str) for settled_id in settlement_ids)):
                    self.logger.error(
                        f'malformed settlement references for {batch_id}; replay will fail closed')
                    continue
                if batch_id not in settlement_ids:
                    batch.storage['lightning_settled_batch_ids'] = [*settlement_ids, batch_id]
            # Persist the settlement ledger and batch reference before the
            # runner can delete its in-memory TxBatch.
            self.wallet.save_db()

    def has_lightning_fee_reservation(
        self, channel_id: str, batch_id: str, fee: Optional[int], cap: int, txid: str,
    ) -> bool:
        if not self._is_btg_network() or fee is None:
            return False
        with self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            entry = budgets.get(channel_id, {})
            pending = entry.get('pending', {})
            if not isinstance(pending, dict):
                return False
            if any(type(value) is not int or value < 0 for value in pending.values()):
                return False
            spent = entry.get('spent', 0)
            if type(spent) is not int or spent < 0:
                return False
            reorg_reserve = entry.get('reorg_reserve', 0)
            if type(reorg_reserve) is not int or reorg_reserve < 0:
                return False
            reserved_fee = pending.get(batch_id)
            reserved_txids = entry.get('txids', {})
            return (type(reserved_fee) is int and fee <= reserved_fee
                    and isinstance(reserved_txids, dict)
                    and txid in reserved_txids.get(batch_id, [])
                    and spent + reorg_reserve + sum(pending.values()) <= cap)

    def confirm_lightning_sweep(
        self, channel_id: str, outpoint: str, tx: Optional[Transaction],
    ) -> None:
        if not self._is_btg_network():
            return
        with self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            entry = self._copy_lightning_fee_entry(budgets.get(channel_id, {}))
            batch_ids = entry.get('outpoints', {}).get(outpoint, [])
        if isinstance(batch_ids, str):
            batch_ids = [batch_ids]
        txid = tx.txid() if tx else None
        reserved_txids = entry.get('txids', {})
        for batch_id in batch_ids:
            if not txid or txid not in reserved_txids.get(batch_id, []):
                continue
            fee = self.actual_lightning_fee(tx)
            self.finalize_lightning_fee_batch(channel_id, batch_id, actual_fee=fee, txid=txid)

    @locked
    def complete_lightning_sweep_replay(
        self, channel_id: str, observed_outpoints: Sequence[str],
    ) -> None:
        """Allow restored batches to finish after LNWatcher completed a full output pass.

        This only releases the startup replay wait. It does not change or refund
        any fee reservation; confirmed spends are settled separately.
        """
        observed_outpoints = set(observed_outpoints)
        with self.wallet.adb.lock, self.wallet.db.lock:
            budgets = self.wallet.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})
            entry = budgets.get(channel_id, {})
            pending = entry.get('pending', {})
            outpoints = entry.get('outpoints', {})
            settled = entry.get('settled', {})
            if (not isinstance(pending, dict) or not isinstance(outpoints, dict)
                    or not isinstance(settled, dict)):
                self.logger.error(f'malformed Lightning replay ledger for {channel_id}; retaining wait')
                return
            batch_outpoints = {}
            for outpoint, batch_ids in outpoints.items():
                if isinstance(batch_ids, str):
                    batch_ids = [batch_ids]
                if not isinstance(batch_ids, (list, tuple)):
                    self.logger.error(f'malformed Lightning outpoint map for {channel_id}; retaining wait')
                    return
                for batch_id in batch_ids:
                    batch_outpoints.setdefault(batch_id, set()).add(outpoint)
            for batch in self.tx_batches.values():
                if batch._lightning_budget_id != channel_id:
                    continue
                batch_id = batch._lightning_fee_batch_id
                # Resolve each restored batch from its own durable proof. An
                # unrelated output can remain deferred (for example, a legacy
                # HTLC handled by another scheduler) without blocking this
                # batch. Conversely, unknown/old ledger state must fail closed.
                required = batch_outpoints.get(batch_id)
                if batch_id in pending and (not required
                                             or not required.issubset(observed_outpoints)):
                    continue

                # A confirmed batch can already have moved its fee into
                # spent/reorg_reserve before the TxBatch record is deleted.
                # Keep a durable reference to that settlement and require both
                # its exact outpoints in this replay and current SPV status for
                # its exact transaction before ending the startup wait.
                settlement_ids = batch.storage.get('lightning_settled_batch_ids', [])
                if (not isinstance(settlement_ids, list)
                        or not all(isinstance(settled_id, str) for settled_id in settlement_ids)
                        or len(set(settlement_ids)) != len(settlement_ids)):
                    continue
                if not settlement_ids and batch_id not in pending:
                    continue
                proof_outpoints = set()
                proof_valid = True
                for settled_id in settlement_ids:
                    record = settled.get(settled_id)
                    if not isinstance(record, dict):
                        proof_valid = False
                        break
                    txid = record.get('txid')
                    confirmation_height = record.get('height')
                    record_outpoints = record.get('outpoints')
                    if (not isinstance(txid, str) or not txid
                            or type(confirmation_height) is not int or confirmation_height <= 0
                            or not isinstance(record_outpoints, (list, tuple))
                            or not record_outpoints
                            or any(not isinstance(outpoint, str) or not outpoint
                                   for outpoint in record_outpoints)):
                        proof_valid = False
                        break
                    try:
                        status = self.wallet.adb.get_tx_height(txid)
                        if status.conf <= 0 or status.height() <= 0:
                            proof_valid = False
                            break
                        confirmed_tx = self.wallet.adb.get_transaction(txid)
                        if confirmed_tx is None:
                            proof_valid = False
                            break
                        confirmed_outpoints = {
                            txin.prevout.to_str() for txin in confirmed_tx.inputs()
                        }
                        if not set(record_outpoints).issubset(confirmed_outpoints):
                            proof_valid = False
                            break
                    except Exception:
                        proof_valid = False
                        break
                    proof_outpoints.update(record_outpoints)
                pending_proof_complete = (
                    batch_id not in pending
                    or (required and required.issubset(observed_outpoints)))
                if (pending_proof_complete and proof_valid
                        and (proof_outpoints or batch_id in pending)
                        and proof_outpoints.issubset(observed_outpoints)):
                    batch._awaiting_lightning_sweep_replay = False

    def actual_lightning_fee(self, tx: Optional[Transaction]) -> Optional[int]:
        if tx is None:
            return None
        partial_tx = PartialTransaction.from_tx(tx)
        # add_info_from_wallet skips complete transactions. These already
        # signed transactions still need authoritative prevout values to derive
        # their actual miner fee after reload.
        for txin in partial_tx.inputs():
            self.wallet.add_input_info(txin, only_der_suffix=False)
        return partial_tx.get_fee()

    def get_lightning_fee_batch_id(self, outpoint: str) -> str:
        return f'legacy:{outpoint}'

    def _maybe_create_new_batch(self, key: str, fee_policy_name: str) -> 'TxBatch':
        assert util.get_running_loop() == util.get_asyncio_loop(), f"this must be run on the asyncio thread!"
        if key not in self.storage:
            self.logger.info(f'creating new batch: {key}')
            self.storage[key] = { 'fee_policy_name': fee_policy_name, 'txids': [], 'prevout': None }
            self.tx_batches[key] = batch = TxBatch(self.wallet, self.storage[key], batch_key=key)
            if self.taskgroup:
                asyncio.ensure_future(self.taskgroup.spawn(self.run_batch(key, batch)))
        return self.tx_batches[key]

    @locked
    def delete_batch(self, key: str) -> None:
        self.logger.info(f'deleting TxBatch {key}')
        self.storage.pop(key)
        self.tx_batches.pop(key)

    def find_batch_by_prevout(self, prevout: str) -> Optional['TxBatch']:
        for k, v in self.tx_batches.items():
            if v._prevout == prevout:
                return v
        return None

    def find_batch_of_txid(self, txid: str) -> Optional[str]:
        for k, v in self.tx_batches.items():
            if v.is_mine(txid):
                return k
        return None

    def is_mine(self, txid: str) -> bool:
        # used to prevent GUI from interfering
        return bool(self.find_batch_of_txid(txid))

    async def run_batch(self, key: str, batch: 'TxBatch') -> None:
        retry_delay = 1
        while True:
            await batch.run()
            if batch.is_done():
                self.delete_batch(key)
                return
            # TxBatchFailure is used for conditions such as a temporarily
            # missing parent transaction. Keep the persisted batch so it can
            # recover after wallet state catches up, but back off to avoid a
            # warning loop for a permanent failure.
            await asyncio.sleep(retry_delay)
            retry_delay = min(retry_delay * 2, 300)

    @log_exceptions
    async def run(self):
        self.taskgroup = OldTaskGroup()
        for key, batch in self.tx_batches.items():
            await self.taskgroup.spawn(self.run_batch(key, batch))
        async with self.taskgroup as group:
            await group.spawn(self.redeem_legacy_htlcs())

    async def redeem_legacy_htlcs(self) -> None:
        while True:
            await asyncio.sleep(self.SLEEP_INTERVAL)
            for sweep_info, channel_id, capacity in list(self._legacy_htlcs.values()):
                await self._maybe_redeem_legacy_htlcs(sweep_info, channel_id, capacity)

    async def _maybe_redeem_legacy_htlcs(
        self, sweep_info: 'SweepInfo', channel_id: Optional[str] = None,
        capacity: Optional[int] = None,
    ) -> None:
        assert sweep_info.csv_delay == 0
        local_height = self.wallet.network.get_local_height()
        wanted_height = sweep_info.our_cltv_abs
        if wanted_height - local_height > 0:
            return
        outpoint = sweep_info.txin.prevout.to_str()
        prev_txid, index = outpoint.split(':')
        if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
            tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
            if tx_mined_status.height() > 0:
                if channel_id:
                    spender_tx = self.wallet.adb.get_transaction(spender_txid)
                    if spender_tx:
                        self.finalize_lightning_fee_batch(
                            channel_id, self.get_lightning_fee_batch_id(outpoint),
                            actual_fee=self.actual_lightning_fee(spender_tx), txid=spender_txid)
                return
            if tx_mined_status.height() not in [TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE]:
                # prevout spent (or spender in mempool), nothing left to do. see also _to_sweep_after() comment.
                return
        self.logger.info(f'will broadcast standalone tx {sweep_info.name}')
        tx = PartialTransaction.from_io([sweep_info.txin], [sweep_info.txout], locktime=sweep_info.our_cltv_abs, version=2)
        reservation_snapshot = None
        if channel_id and self._is_btg_network():
            tx.add_info_from_wallet(self.wallet)
            cap = self.lightning_fee_cap(capacity)
            fee = tx.get_fee()
            if fee is None:
                self.logger.warning(f'cannot determine Lightning recovery fee for {outpoint}; leaving sweep queued')
                return
            reservation_snapshot = self.get_lightning_fee_reservation_snapshot(
                channel_id, self.get_lightning_fee_batch_id(outpoint), [outpoint])
            if not self.reserve_lightning_fee(
                channel_id, self.get_lightning_fee_batch_id(outpoint), fee, cap,
                replacement=True,
                outpoints=[outpoint],
                txid=tx.txid(),
                candidate_inputs=[outpoint],
                prior_txids=reservation_snapshot[2],
            ):
                return
            await run_in_thread(self.wallet.save_db)
        try:
            self.wallet.sign_transaction(tx, password=None, ignore_warnings=True)
        except Exception:
            if channel_id and reservation_snapshot:
                previous_fee, previous_outpoints, previous_txids = reservation_snapshot
                self.release_lightning_fee_reservation(
                    channel_id, self.get_lightning_fee_batch_id(outpoint),
                    previous_fee=previous_fee, previous_outpoints=previous_outpoints,
                    previous_txids=previous_txids)
                await run_in_thread(self.wallet.save_db)
            raise
        if await self.wallet.network.try_broadcasting(tx, sweep_info.name):
            self.wallet.adb.add_transaction(tx)

    async def get_password(self, txid: str) -> Optional[str]:
        # daemon, android have password in memory
        password = self.wallet.get_unlocked_password()
        if password:
            return password
        future = self.get_password_future(txid)
        try:

            await future
        except asyncio.CancelledError as e:
            return None
        password = future.result()
        return password

    @locked
    def set_password_future(self, password: Optional[str]) -> None:
        if self.password_future is not None:
            if password is not None:
                self.password_future.set_result(password)
            else:
                self.password_future.cancel()
            self.password_future = None
            util.trigger_callback('password_not_required', self.wallet)

    @locked
    def get_password_future(self, txid: str):
        if self.password_future is None:
            self.password_future = asyncio.Future()
            self.password_future.txids = []
            self.logger.info(f'password required: {txid}')
        self.password_future.txids.append(txid)
        util.trigger_callback('password_required', self.wallet)
        return self.password_future


class TxBatch(Logger):

    def __init__(self, wallet: 'Abstract_Wallet', storage: StoredDict, *, batch_key: Optional[str] = None):
        Logger.__init__(self)
        self.wallet = wallet
        self.storage = storage
        self.lock = threading.RLock()
        self.batch_payments = []  # type: List[PartialTxOutput]      # payments we need to make
        self.batch_inputs = {}  # type: Dict[TxOutpoint, SweepInfo]  # inputs we need to sweep
        # list of tx that were broadcast. Each tx is a RBF replacement of the previous one. Ony one can get mined.
        self._prevout = storage.get('prevout')  # type: Optional[str]
        self._batch_txids = storage['txids']  # type: List[str]
        self._fee_policy_name = storage.get('fee_policy_name', 'default')  # type: str
        self._base_tx = None  # type: Optional[PartialTransaction]   # current batch tx. last element of batch_txids
        self._parent_tx = None  # type: Optional[PartialTransaction]
        self._unconfirmed_sweeps = set()  # type: Set[TxOutpoint]  # inputs we are sweeping (until spending tx is confirmed)
        self._lightning_budget_id = storage.get('lightning_budget_id')
        self._lightning_fee_cap = storage.get('lightning_fee_cap')
        self._batch_key = batch_key or storage.get('batch_key', '')
        self._lightning_fee_batch_id = storage.get('lightning_fee_batch_id') or uuid.uuid4().hex
        # Sweep inputs are intentionally replayed by lnwatcher after startup.
        # Keep the persisted fee reservation alive until that replay arrives;
        # the batch runner starts before watcher callbacks on some startups.
        self._awaiting_lightning_sweep_replay = bool(self._lightning_budget_id)
        self._legacy_unbudgeted_lightning = (
            TxBatcher._is_btg_network()
            and self._fee_policy_name == 'lnwatcher'
            and (bool(self._batch_txids) or self._prevout is not None)
            and not self._lightning_budget_id
        )

    def set_lightning_fee_budget(self, channel_id: str, capacity: Optional[int]) -> None:
        cap = TxBatcher.lightning_fee_cap(capacity)
        if cap <= 0:
            self.logger.warning(
                f'Lightning recovery fee budget unavailable for {channel_id}; '
                'sweep remains queued until channel capacity is known')
        if self._lightning_budget_id not in (None, channel_id):
            raise TxBatchFailure('attempted to mix Lightning channels in a recovery batch')
        self._lightning_budget_id = channel_id
        self._lightning_fee_cap = cap
        self.storage['lightning_budget_id'] = channel_id
        self.storage['lightning_fee_cap'] = cap
        self.storage['batch_key'] = self._batch_key
        self.storage['lightning_fee_batch_id'] = self._lightning_fee_batch_id

    @property
    def fee_policy(self) -> FeePolicy:
        # Raw config.get() bypasses ConfigVar defaults, including BTG's
        # manual fee rate when the server supplies no ETA estimate.
        config = self.wallet.config
        if self._fee_policy_name == 'default':
            descriptor = config.FEE_POLICY
        elif self._fee_policy_name == 'lnwatcher':
            descriptor = config.FEE_POLICY_LIGHTNING
        elif self._fee_policy_name == 'swaps':
            descriptor = config.FEE_POLICY_SWAPS
        else:
            cv_name = 'fee_policy' + '.' + self._fee_policy_name
            descriptor = config.get(cv_name, 'eta:2')
        return FeePolicy(descriptor)

    @log_exceptions
    async def run(self) -> None:
        while not self.is_done():
            await asyncio.sleep(self.wallet.txbatcher.SLEEP_INTERVAL)
            if not (self.wallet.network and self.wallet.network.is_connected()):
                continue
            try:
                await self.run_iteration()
            except TxBatchFailure as e:
                self.logger.warning(str(e))
                break
            except Exception as e:
                self.logger.exception(f'TxBatch error: {repr(e)}')
                break

    def is_mine(self, txid: str) -> bool:
        return txid in self._batch_txids

    @locked
    def add_payment_output(self, output: 'PartialTxOutput') -> None:
        # todo: maybe we should raise NotEnoughFunds here
        self.batch_payments.append(output)

    def is_dust(self, sweep_info: SweepInfo) -> bool:
        """Can raise NoDynamicFeeEstimates."""
        if sweep_info.dust_override:
            return False
        if sweep_info.txout is not None:
            return False
        value = sweep_info.txin.value_sats()
        witness_size = len(sweep_info.txin.make_witness(71*b'\x00'))
        tx_size_vbytes = 84 + witness_size//4     # assumes no batching, sweep to p2wpkh
        fee = self.fee_policy.estimate_fee(tx_size_vbytes, network=self.wallet.network)
        is_dust = value - fee <= dust_threshold()
        self.logger.info(f'{sweep_info.name} size = {tx_size_vbytes}: {is_dust=}')
        return is_dust

    @locked
    def add_sweep_input(self, sweep_info: 'SweepInfo') -> bool:
        """Can raise BelowDustLimit or NoDynamicFeeEstimates."""
        if sweep_info.is_expired(self.wallet.adb.get_local_height()):
            self.logger.info(f'not adding expired sweep: {sweep_info.name}')
            return True
        if self.is_dust(sweep_info):
            # note: this uses the current fee estimates. Just because something is dust
            #       at the current fee levels, if fees go down, it might still become
            #       worthwhile to sweep. So callers might want to retry later.
            raise BelowDustLimit
        txin = sweep_info.txin
        if txin.prevout in self._unconfirmed_sweeps:
            return True
        # early return if the spending tx is confirmed
        # if its block is orphaned, the txin will be added again
        prevout = txin.prevout.to_str()
        prev_txid, index = prevout.split(':')
        if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
            tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
            if tx_mined_status.height() > 0:
                # Do not queue an output while any spender is reported, but
                # only SPV-confirmed spends count as terminal replay evidence.
                return tx_mined_status.conf > 0
        self._unconfirmed_sweeps.add(txin.prevout)
        self._awaiting_lightning_sweep_replay = False
        self.logger.info(f'add_sweep_info: {sweep_info.name} {sweep_info.txin.prevout.to_str()}')
        self.batch_inputs[txin.prevout] = sweep_info
        return True

    @locked
    def _to_pay_after(self, tx: Optional[PartialTransaction]) -> Sequence[PartialTxOutput]:
        if not tx:
            return self.batch_payments
        # note: the below is equivalent to
        #   to_pay = multiset(self.batch_payments) - multiset(tx.outputs())
        to_pay = []
        outputs = copy.deepcopy(tx.outputs())
        for x in self.batch_payments:
            if x not in outputs:
                to_pay.append(x)
            else:
                outputs.remove(x)
        return to_pay

    @locked
    def has_only_batch_outputs(self, tx: PartialTransaction) -> bool:
        """Whether all outputs of tx are ours, batch payments, or txouts of the sweep inputs it spends."""
        prevouts = set(txin.prevout for txin in tx.inputs())
        expected = list(self.batch_payments)
        expected += [s.txout for p, s in self.batch_inputs.items() if s.txout and p in prevouts]
        for txout in tx.outputs():
            if self.wallet.is_mine(txout.address):
                continue
            if txout not in expected:
                return False
            expected.remove(txout)
        return True

    @locked
    def _to_sweep_after(self, tx: Optional[PartialTransaction]) -> Dict[TxOutpoint, SweepInfo]:
        tx_prevouts = set(txin.prevout for txin in tx.inputs()) if tx else set()
        result = []  # type: list[tuple[TxOutpoint, SweepInfo]]
        for prevout, sweep_info in list(self.batch_inputs.items()):
            assert prevout == sweep_info.txin.prevout
            if prevout in tx_prevouts:
                # the current batch tx spends this input. We must not drop the sweep_info
                # here: add_sweep_info_to_tx needs it to sign the replacement of that tx.
                continue
            if sweep_info.is_expired(self.wallet.adb.get_local_height()):
                self.logger.info(f"sweep expired, giving up on {sweep_info.name} {prevout}")
                self.batch_inputs.pop(prevout)
                self._unconfirmed_sweeps.discard(prevout)
                continue
            prev_txid, index = prevout.to_str().split(':')
            if not (prev_tx := self.wallet.adb.db.get_transaction(prev_txid)):
                continue
            if sweep_info.is_anchor():
                prev_tx_mined_status = self.wallet.adb.get_tx_height(prev_txid)
                if prev_tx_mined_status.conf > 0:
                    self.logger.info(f"anchor not needed {prevout}")
                    self.batch_inputs.pop(prevout)
                    continue
                prev_tx_current_fee = self.wallet.adb.get_tx_fee(prev_txid)
                try:
                    prev_tx_target_fee = self.fee_policy.estimate_fee(
                        prev_tx.estimated_size(),
                        network=self.wallet.network,
                    )
                except NoDynamicFeeEstimates:
                    prev_tx_target_fee = None
                fees_available = prev_tx_current_fee and prev_tx_target_fee
                if fees_available and prev_tx_current_fee > prev_tx_target_fee:
                    self.logger.info(
                        f"not using anchor now, fee sufficient: "
                        f"{prev_tx_current_fee=} > {prev_tx_target_fee=}", only_once=True,
                    )
                    continue
            if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
                tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
                if tx_mined_status.height() not in [TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE]:
                    # spent by a tx that is not our base_tx (mempool or mined).
                    # do not compete with it, even if it is unconfirmed:
                    #  - it might be ours (e.g. another device with the same seed)
                    #  - for timelocked outputs (e.g. in lightning), by the time the counterparty can spend,
                    #    our exclusive window has passed already. we don't engage in rbf race.
                    # FIXME electrum server could lie and inject unconfirmed spends
                    continue
            result.append((prevout, sweep_info))
        return dict(result)

    def _should_bump_fee(self, base_tx: Optional[PartialTransaction]) -> bool:
        if base_tx is None:
            return False
        if not self.is_mine(base_tx.txid()):
            return False
        base_tx_fee = base_tx.get_fee()
        recommended_fee = self.fee_policy.estimate_fee(base_tx.estimated_size(), network=self.wallet.network)
        should_bump_fee = base_tx_fee * 1.1 < recommended_fee
        if should_bump_fee:
            self.logger.info(f'base tx fee too low {base_tx_fee} < {recommended_fee}. we will bump the fee')
        return should_bump_fee

    def is_done(self):
        # todo: require more than one confirmation
        return (not self._awaiting_lightning_sweep_replay
                and len(self.batch_inputs) == 0 and len(self.batch_payments) == 0
                and len(self._batch_txids) == 0 and self._prevout is None)

    async def find_base_tx(self) -> Optional[PartialTransaction]:
        if not self._prevout:
            return None
        prev_txid, index = self._prevout.split(':')
        txid = self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index))
        wallet_tx = self.wallet.adb.get_transaction(txid) if txid else None
        if not wallet_tx:
            return None
        tx = PartialTransaction.from_tx(wallet_tx)  # strips witness (hence rebroadcasting wallet_tx below)
        tx.add_info_from_wallet(self.wallet)  # this sets is_change

        if self.is_mine(txid):
            if self._base_tx is None:
                self.logger.info(f'found base_tx {txid}')
            self._base_tx = tx
        elif self.has_only_batch_outputs(tx):
            self.logger.info(f'base tx was replaced by {tx.txid()}')
            self._new_base_tx(tx)
        else:
            # do not replace it: our replacement would pay its outputs
            self.logger.info(f'base tx was replaced by {tx.txid()}, which has outputs not in batch')
            self._start_new_batch(tx)
        # if tx is confirmed or local, we will start a new batch
        tx_mined_status = self.wallet.adb.get_tx_height(txid)
        if tx_mined_status.conf > 0:
            self.logger.info(f'base tx confirmed {txid}')
            if self._lightning_budget_id:
                self.wallet.txbatcher.finalize_lightning_fee_batch(
                    self._lightning_budget_id, self._lightning_fee_batch_id,
                    actual_fee=self.wallet.txbatcher.actual_lightning_fee(wallet_tx), txid=txid)
            self._clear_unconfirmed_sweeps(tx)
            self._start_new_batch(tx)
        if tx_mined_status.height() in [TX_HEIGHT_LOCAL]:
            # this may happen if our Electrum server is unresponsive
            # server could also be lying to us. Rebroadcasting might
            # help, if we have switched to another server.
            can_rebroadcast = True
            if self._lightning_budget_id:
                can_rebroadcast = self.wallet.txbatcher.has_lightning_fee_reservation(
                    self._lightning_budget_id, self._lightning_fee_batch_id,
                    tx.get_fee(), self._lightning_fee_cap or 0, txid)
            elif self._legacy_unbudgeted_lightning:
                can_rebroadcast = False
            if can_rebroadcast:
                await self.wallet.network.try_broadcasting(wallet_tx, 'batch')

        return self._base_tx

    async def run_iteration(self) -> None:
        if self._legacy_unbudgeted_lightning:
            self.logger.error(
                'not processing legacy Lightning batch without a persisted fee budget; '
                'its prior sweeps have no channel attribution')
            return
        if self._parent_tx and not self.wallet.adb.get_transaction(self._parent_tx.txid()):
            raise TxBatchFailure(f"parent tx missing, dropping batch {len(self.batch_inputs)=}, {len(self.batch_payments)=}")
        base_tx = await self.find_base_tx()
        if base_tx and base_tx.txid() != self._batch_txids[-1]:
            # FIXME: this might get stuck forever if base_tx legitimately doesn't get accepted
            self.logger.debug(f'waiting for latest base_tx: {self._batch_txids[-1]}', only_once=True)
            return
        try:
            tx = self.create_next_transaction(base_tx)
        except NoDynamicFeeEstimates:
            self.logger.debug('no dynamic fee estimates available')
            return
        except Exception as e:
            if base_tx:
                self.logger.exception(f'Cannot create batch transaction: {repr(e)}')
                self._start_new_batch(base_tx)
                return
            else:
                # will be caught by txBatcher
                raise

        if tx is None:
            # nothing to do
            return

        fee_reservation_snapshot = None
        fee_outpoints = []
        if self._lightning_budget_id:
            tx.add_info_from_wallet(self.wallet)
            fee = tx.get_fee()
            if fee is None:
                self.logger.warning(
                    f'cannot determine Lightning recovery fee for {self._lightning_budget_id}; '
                    'leaving sweep queued')
                return
            fee_outpoints = [
                txin.prevout.to_str() for txin in tx.inputs()
                if txin.prevout in self.batch_inputs
            ]
            fee_reservation_snapshot = self.wallet.txbatcher.get_lightning_fee_reservation_snapshot(
                self._lightning_budget_id, self._lightning_fee_batch_id, fee_outpoints)
            # A reservation is written before signing. If a transient failure
            # happens in that window, the batch can have a reservation but no
            # persisted txid yet. Reuse that same logical reservation on the
            # retry instead of rejecting it as a duplicate batch ID.
            replacing_reserved_batch = bool(self._batch_txids) or fee_reservation_snapshot[0] is not None
            prior_txids = list(self._batch_txids)
            if not self.wallet.txbatcher.reserve_lightning_fee(
                self._lightning_budget_id, self._lightning_fee_batch_id,
                fee, self._lightning_fee_cap,
                replacement=replacing_reserved_batch,
                outpoints=fee_outpoints,
                txid=tx.txid(),
                candidate_inputs=[txin.prevout.to_str() for txin in tx.inputs()],
                prior_txids=prior_txids,
            ):
                # Keep the sweep queued so it can be retried after the quote
                # changes. It must not be signed or broadcast above the cap.
                return
            # Flush the reservation before the transaction can be signed or
            # reach the network. A failed save leaves the sweep unsigned.
            await run_in_thread(self.wallet.save_db)

        # add tx to wallet, in order to reserve utxos
        # note: This saves the tx as local *unsigned*. It is replaced by the signed tx below.
        #       This is a no-op if tx replaces a tx that is in the mempool.
        self.wallet.adb.add_transaction(tx)
        # await password
        try:
            signed_tx = await self.sign_transaction(tx)
        except Exception:
            self.wallet.adb.remove_transaction(tx.txid())
            if self._lightning_budget_id and fee_reservation_snapshot:
                previous_fee, previous_outpoints, previous_txids = fee_reservation_snapshot
                self.wallet.txbatcher.release_lightning_fee_reservation(
                    self._lightning_budget_id, self._lightning_fee_batch_id,
                    previous_fee=previous_fee, previous_outpoints=previous_outpoints,
                    previous_txids=previous_txids)
                await run_in_thread(self.wallet.save_db)
            raise
        if not signed_tx:
            self.wallet.adb.remove_transaction(tx.txid())
            if self._lightning_budget_id and fee_reservation_snapshot:
                previous_fee, previous_outpoints, previous_txids = fee_reservation_snapshot
                self.wallet.txbatcher.release_lightning_fee_reservation(
                    self._lightning_budget_id, self._lightning_fee_batch_id,
                    previous_fee=previous_fee, previous_outpoints=previous_outpoints,
                    previous_txids=previous_txids)
                await run_in_thread(self.wallet.save_db)
            return
        # save the signed tx, so that find_base_tx can rebroadcast it
        self.wallet.adb.add_transaction(tx)

        # save local base_tx
        self._new_base_tx(tx)
        if self._lightning_budget_id:
            await run_in_thread(self.wallet.save_db)

        if not await self.wallet.network.try_broadcasting(tx, 'batch'):
            self.logger.info(f'cannot broadcast tx {tx.txid()}')
            if base_tx:
                # The most likely cause is that base_tx is not
                # replaceable. This may be the case if it has children
                # (because we don't pay enough fees to replace them)
                # or if we are trying to sweep unconfirmed inputs
                # (replacement-adds-unconfirmed error)

                # it is OK to remove the transaction, because
                # create_next_transaction will create a new tx that is
                # incompatible with the one we remove here, so we
                # cannot double pay.
                self.wallet.adb.remove_transaction(tx.txid())
                self.logger.info(f'starting new batch because could not broadcast')
                self._start_new_batch(base_tx)
            else:
                # it is dangerous to remove the transaction if there
                # is no base_tx. Indeed, the transaction might have
                # been broadcast. So, we just keep the transaction as
                # local, and we will try to rebroadcast it later (see
                # above).
                #
                # FIXME: it should be possible to ensure that
                # create_next_transaction creates transactions that
                # spend the same coins, using self._prevout. This
                # would make them incompatible, and safe to broadcast.
                pass

    async def sign_transaction(self, tx: PartialTransaction) -> Optional[PartialTransaction]:
        tx.add_info_from_wallet(self.wallet)  # this adds input amounts
        self.add_sweep_info_to_tx(tx)
        pw_required = self.wallet.has_keystore_encryption() and tx.requires_keystore()
        password = await self.wallet.txbatcher.get_password(tx.txid()) if pw_required else None
        if password is None and pw_required:
            return None
        self.wallet.sign_transaction(tx, password)
        assert tx.is_complete()
        return tx

    def create_next_transaction(self, base_tx: Optional[PartialTransaction]) -> Optional[PartialTransaction]:
        to_pay = self._to_pay_after(base_tx)
        to_sweep = self._to_sweep_after(base_tx)
        to_sweep_now = []  # type: list[SweepInfo]
        for k, v in to_sweep.items():
            can_broadcast, wanted_height = self._can_broadcast(v, base_tx)
            if can_broadcast:
                to_sweep_now.append(v)
            else:
                self.wallet.add_future_tx(v, wanted_height)
        while True:
            if not to_pay and not to_sweep_now and not self._should_bump_fee(base_tx):
                return None
            try:
                tx = self._create_batch_tx(base_tx=base_tx, to_sweep=to_sweep_now, to_pay=to_pay)
            except NotEnoughFunds:
                if to_pay:
                    k = max(to_pay, key=lambda x: x.value)
                    self.logger.info(f'Not enough funds, removing output {k}')
                    to_pay.remove(k)
                    continue
                else:
                    self.logger.info(f'Not enough funds, waiting')
                    return None
            # 100 kb max standardness rule
            if tx.estimated_size() < 100_000:
                break
            to_sweep_now = to_sweep_now[0:len(to_sweep_now)//2]
            to_pay = to_pay[0:len(to_pay)//2]

        self.logger.info(f'created tx {tx.txid()} with {len(tx.inputs())} inputs and {len(tx.outputs())} outputs')
        return tx

    def add_sweep_info_to_tx(self, base_tx: PartialTransaction) -> None:
        for txin in base_tx.inputs():
            if sweep_info := self.batch_inputs.get(txin.prevout):
                if hasattr(sweep_info.txin, 'make_witness'):
                    txin.make_witness = sweep_info.txin.make_witness
                    txin.privkey = sweep_info.txin.privkey
                    txin.witness_script = sweep_info.txin.witness_script
                    txin.script_sig = sweep_info.txin.script_sig

    def _create_batch_tx(
        self,
        *,
        base_tx: Optional[PartialTransaction],
        to_sweep: Sequence[SweepInfo],
        to_pay: Sequence[PartialTxOutput],
    ) -> PartialTransaction:
        self.logger.info(f'to_sweep: {[x.txin.prevout.to_str() for x in to_sweep]}')
        self.logger.info(f'to_pay: {to_pay}')
        inputs = []  # type: List[PartialTxInput]
        outputs = []  # type: List[PartialTxOutput]
        locktime = base_tx.locktime if base_tx else None
        # sort inputs so that txin-txout pairs are first
        for sweep_info in sorted(to_sweep, key=lambda x: not bool(x.txout)):
            if sweep_info.our_cltv_abs is not None:
                if locktime is None or locktime < sweep_info.our_cltv_abs:  # FIXME height vs timestamp confusion
                    # nLockTime must be greater than or equal to the stack operand.
                    locktime = sweep_info.our_cltv_abs
            inputs.append(copy.deepcopy(sweep_info.txin))
            if sweep_info.txout:
                outputs.append(sweep_info.txout)
        self.logger.info(f'locktime: {locktime}')
        outputs += to_pay
        inputs += self._create_inputs_from_tx_change(self._parent_tx, base_tx) if self._parent_tx else []
        # create tx
        coins = self.wallet.get_spendable_coins(nonlocal_only=True)
        tx = self.wallet.make_unsigned_transaction(
            coins=coins,
            fee_policy=self.fee_policy,
            base_tx=base_tx,
            inputs=inputs,
            outputs=outputs,
            locktime=locktime,
            BIP69_sort=False,
            merge_duplicate_outputs=False,
        )
        # this assert will fail if we merge duplicate outputs
        for o in outputs: assert o in tx.outputs()
        return tx

    def _clear_unconfirmed_sweeps(self, tx: PartialTransaction) -> None:
        # this ensures that we can accept an input again,
        # in case the sweeping tx has been removed from the blockchain after a reorg
        for txin in tx.inputs():
            if txin.prevout in self._unconfirmed_sweeps:
                self._unconfirmed_sweeps.remove(txin.prevout)

    @locked
    def _start_new_batch(self, tx: Optional[PartialTransaction]) -> None:
        use_change = tx and tx.has_change() and any([txout in self.batch_payments for txout in tx.outputs()])
        self.batch_payments = self._to_pay_after(tx)
        self.batch_inputs = self._to_sweep_after(tx)
        self._batch_txids.clear()
        if self._lightning_budget_id:
            self._lightning_fee_batch_id = uuid.uuid4().hex
            self.storage['lightning_fee_batch_id'] = self._lightning_fee_batch_id
        self._base_tx = None
        self._parent_tx = tx if use_change else None
        self._prevout = None
        if self._lightning_budget_id:
            self.storage['prevout'] = None

    @locked
    def _new_base_tx(self, tx: PartialTransaction) -> None:
        self._prevout = tx.inputs()[0].prevout.to_str()
        self.storage['prevout'] = self._prevout
        if tx.has_change():
            self._batch_txids.append(tx.txid())
            self._base_tx = tx
        else:
            self.logger.info(f'starting new batch because current base tx does not have change')
            self._start_new_batch(tx)

    def _create_inputs_from_tx_change(
            self, parent_tx: PartialTransaction, base_tx: Optional[PartialTransaction],
    ) -> List[PartialTxInput]:
        inputs = []
        parent_txid = bytes.fromhex(parent_tx.txid())
        base_prevouts = set(txin.prevout for txin in base_tx.inputs()) if base_tx else set()
        for index, o in enumerate(parent_tx.outputs()):
            if not o.is_change:
                continue
            wanted = TxOutpoint(parent_txid, index)
            if wanted in base_prevouts:
                continue
            coins = self.wallet.adb.get_addr_utxo(o.address)
            if utxo := coins.get(wanted):
                inputs.append(utxo)
            else:
                raise Exception('parent_tx outpoint not in adb')
        for txin in inputs:
            txin.nsequence = 0xffffffff - 2
        return inputs

    def _can_broadcast(self, sweep_info: 'SweepInfo', base_tx: 'Transaction') -> Tuple[bool, Optional[int]]:
        prevout = sweep_info.txin.prevout.to_str()
        name = sweep_info.name
        prev_txid, index = prevout.split(':')
        can_broadcast = True
        wanted_height_cltv = None
        wanted_height_csv = None
        local_height = self.wallet.network.get_local_height()
        if sweep_info.our_cltv_abs:
            wanted_height_cltv = sweep_info.our_cltv_abs
            if wanted_height_cltv - local_height > 0:
                can_broadcast = False
        prev_height = self.wallet.adb.get_tx_height(prev_txid).height()
        if sweep_info.csv_delay:
            if prev_height > 0:
                wanted_height_csv = prev_height + sweep_info.csv_delay - 1
                if wanted_height_csv - local_height > 0:
                    can_broadcast = False
            else:
                can_broadcast = False
                wanted_height_csv = local_height + sweep_info.csv_delay
        if not can_broadcast:
            wanted_height = max((wanted_height_csv or 0), (wanted_height_cltv or 0))
        else:
            wanted_height = None
        if base_tx and prev_height <= 0:
            # we cannot add unconfirmed inputs to existing base_tx (per RBF rules)
            # thus, we will wait until the current batch is confirmed
            if can_broadcast:
                can_broadcast = False
                wanted_height = local_height + 1
        return can_broadcast, wanted_height

