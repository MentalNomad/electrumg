import unittest

from electrum.equihash import gbp_validate, get_minimal_from_indices


class _PaddedCollisionDigest:
    """Constructs a 200,9 witness whose padded collision bits cancel later."""

    def __init__(self, index=0):
        self.index = index

    def copy(self):
        return _PaddedCollisionDigest(self.index)

    def update(self, data):
        self.index = int.from_bytes(data, 'little')

    def digest(self):
        # The 13th collision bit is inside the three-byte word but outside the
        # legacy check of its first two bytes. Indices 0 and 2 cancel at row 1.
        value = (1 << (200 - 13)) if self.index < 2 else 0
        return value.to_bytes(25, 'big') + bytes(25)


class _MappedDigest:
    def __init__(self, n, values=None):
        self.n = n
        self.values = values or {}
        self.group = 0

    def copy(self):
        return _MappedDigest(self.n, self.values)

    def update(self, data):
        self.group = int.from_bytes(data, 'little')

    def digest(self):
        per_hash = 512 // self.n
        width = self.n // 8
        return b''.join(
            self.values.get(self.group * per_hash + slot, 0).to_bytes(
                width, 'big') for slot in range(per_hash))


class EquihashCollisionWidthTests(unittest.TestCase):
    def test_200_9_rejects_collision_that_only_matches_after_padded_bits(self):
        minimal = get_minimal_from_indices(list(range(1 << 9)), 21)
        self.assertFalse(
            gbp_validate(_PaddedCollisionDigest(), minimal, 200, 9))


class EquihashPackedVerifierTests(unittest.TestCase):
    PARAMS = ((200, 9), (144, 5), (48, 5), (96, 5))

    def _solution(self, n, k, indices=None):
        if indices is None:
            indices = list(range(1 << k))
        return get_minimal_from_indices(indices, n // (k + 1) + 1)

    def test_supported_parameter_sets_accept_ordered_unique_zero_roots(self):
        for n, k in self.PARAMS:
            with self.subTest(n=n, k=k):
                self.assertTrue(
                    gbp_validate(_MappedDigest(n), self._solution(n, k), n, k))

    def test_collision_differences_cannot_cancel_in_later_rounds(self):
        for n, k in self.PARAMS:
            collision = n // (k + 1)
            solution = self._solution(n, k)
            # Each pair cancels one round after the collision must reject it;
            # checking only the final zero root would accept these cases.
            for round_index in range(k - 1):
                for bit in range(collision):
                    value = 1 << (n - round_index * collision - bit - 1)
                    digest = _MappedDigest(n, {0: value, 1 << (round_index + 1): value})
                    with self.subTest(n=n, k=k, round=round_index, bit=bit):
                        self.assertFalse(gbp_validate(digest, solution, n, k))

    def test_subtree_order_is_canonical(self):
        for n, k in self.PARAMS:
            for level in range(k):
                indices = list(range(1 << k))
                width = 1 << level
                indices[:2 * width] = indices[width:2 * width] + indices[:width]
                with self.subTest(n=n, k=k, level=level):
                    self.assertFalse(gbp_validate(
                        _MappedDigest(n), self._solution(n, k, indices), n, k))

    def test_duplicate_indices_across_subtrees_are_rejected(self):
        for n, k in self.PARAMS:
            for level in range(k):
                indices = list(range(1 << k))
                indices[1 << level] = indices[0]
                with self.subTest(n=n, k=k, level=level):
                    self.assertFalse(gbp_validate(
                        _MappedDigest(n), self._solution(n, k, indices), n, k))

    def test_nonzero_final_root_is_rejected(self):
        n, k = 48, 5
        digest = _MappedDigest(n, {0: 1})
        self.assertFalse(gbp_validate(digest, self._solution(n, k), n, k))


if __name__ == '__main__':
    unittest.main()
