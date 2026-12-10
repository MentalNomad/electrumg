# ZCASH implementation: https://github.com/zcash/zcash/blob/master/qa/rpc-tests/test_framework/equihash.py
from hashlib import blake2b
from operator import itemgetter
import struct
from functools import reduce

DEBUG = False
VERBOSE = False


word_size = 32
word_mask = (1<<word_size)-1


def expand_array(inp, out_len, bit_len, byte_pad=0):
    assert bit_len >= 8 and word_size >= 7+bit_len

    out_width = (bit_len+7)//8 + byte_pad
    assert out_len == 8*out_width*len(inp)//bit_len
    out = bytearray(out_len)

    bit_len_mask = (1 << bit_len) - 1

    # The acc_bits least-significant bits of acc_value represent a bit sequence
    # in big-endian order.
    acc_bits = 0
    acc_value = 0

    j = 0
    for i in range(len(inp)):
        acc_value = ((acc_value << 8) & word_mask) | inp[i]
        acc_bits += 8

        # When we have bit_len or more bits in the accumulator, write the next
        # output element.
        if acc_bits >= bit_len:
            acc_bits -= bit_len
            value = (acc_value >> acc_bits) & bit_len_mask
            out[j + byte_pad:j + out_width] = value.to_bytes(out_width - byte_pad, 'big')
            j += out_width

    return out


def compress_array(inp, out_len, bit_len, byte_pad=0):
    assert bit_len >= 8 and word_size >= 7+bit_len

    in_width = (bit_len+7)//8 + byte_pad
    assert out_len == bit_len*len(inp)//(8*in_width)
    out = bytearray(out_len)

    bit_len_mask = (1 << bit_len) - 1

    # The acc_bits least-significant bits of acc_value represent a bit sequence
    # in big-endian order.
    acc_bits = 0
    acc_value = 0

    j = 0
    for i in range(out_len):
        # When we have fewer than 8 bits left in the accumulator, read the next
        # input element.
        if acc_bits < 8:
            acc_value = ((acc_value << bit_len) & word_mask) | inp[j]
            for x in range(byte_pad, in_width):
                acc_value = acc_value | (
                    (
                        # Apply bit_len_mask across byte boundaries
                        inp[j+x] & ((bit_len_mask >> (8*(in_width-x-1))) & 0xFF)
                    ) << (8*(in_width-x-1))) # Big-endian
            j += in_width
            acc_bits += bit_len

        acc_bits -= 8
        out[i] = (acc_value >> acc_bits) & 0xFF

    return out


def get_indices_from_minimal(minimal, bit_len):
    eh_index_size = 4
    assert (bit_len+7)//8 <= eh_index_size
    len_indices = 8*eh_index_size*len(minimal)//bit_len
    byte_pad = eh_index_size - (bit_len+7)//8
    expanded = expand_array(minimal, len_indices, bit_len, byte_pad)
    return [struct.unpack('>I', expanded[i:i+4])[0] for i in range(0, len_indices, eh_index_size)]


def get_minimal_from_indices(indices, bit_len):
    eh_index_size = 4
    assert (bit_len+7)//8 <= eh_index_size
    len_indices = len(indices)*eh_index_size
    min_len = bit_len*len_indices//(8*eh_index_size)
    byte_pad = eh_index_size - (bit_len+7)//8
    byte_indices = bytearray(b''.join([struct.pack('>I', i) for i in indices]))
    return compress_array(byte_indices, min_len, bit_len, byte_pad)


def hash_nonce(digest, nonce):
    for i in range(8):
        digest.update(struct.pack('<I', nonce >> (32*i) & 0xffffffff))

def hash_xi(digest, xi):
    digest.update(struct.pack('<I', xi))
    return digest # For chaining


def count_zeroes(h):
    # Convert to binary string
    if type(h) == bytearray:
        h = ''.join('{0:08b}'.format(x) for x in h)
    else:
        h = ''.join('{0:08b}'.format(ord(x)) for x in h)
    # Count leading zeroes
    return (h+'1').index('1')


def has_collision(ha, hb, i, l):
    collision_bytes = (l + 7) // 8
    start = (i - 1) * collision_bytes
    end = i * collision_bytes
    res = [ha[j] == hb[j] for j in range(start, end)]
    return reduce(lambda x, y: x and y, res)


def distinct_indices(a, b):
    for i in a:
        for j in b:
            if i == j:
                return False
    return True


def xor(ha, hb):
    # The verifier combines equal-width byte strings at every collision row.
    # Integer XOR performs the bytewise operation in C and preserves the
    # bytearray representation consumed by the next row.
    width = min(len(ha), len(hb))
    value = int.from_bytes(ha[:width], 'little') ^ int.from_bytes(hb[:width], 'little')
    return bytearray(value.to_bytes(width, 'little'))


def gbp_basic(digest, n, k):
    '''Implementation of Basic Wagner's algorithm for the GBP.'''
    validate_params(n, k)
    collision_length = n/(k+1)
    hash_length = (k+1)*((collision_length+7)//8)
    indices_per_hash_output = 512/n

    # 1) Generate first list
    if DEBUG: print('Generating first list')
    X = []
    tmp_hash = ''
    for i in range(0, 2**(collision_length+1)):
        r = i % indices_per_hash_output
        if r == 0:
            # X_i = H(I||V||x_i)
            curr_digest = digest.copy()
            hash_xi(curr_digest, i/indices_per_hash_output)
            tmp_hash = curr_digest.digest()
        X.append((
            expand_array(bytearray(tmp_hash[r*n/8:(r+1)*n/8]),
                         hash_length, collision_length),
            (i,)
        ))

    # 3) Repeat step 2 until 2n/(k+1) bits remain
    for i in range(1, k):
        if DEBUG: print('Round %d:' % i)

        # 2a) Sort the list
        if DEBUG: print('- Sorting list')
        X.sort(key=itemgetter(0))
        if DEBUG and VERBOSE:
            for Xi in X[-32:]:
                print('%s %s' % (print_hash(Xi[0]), Xi[1]))

        if DEBUG: print('- Finding collisions')
        Xc = []
        while len(X) > 0:
            # 2b) Find next set of unordered pairs with collisions on first n/(k+1) bits
            j = 1
            while j < len(X):
                if not has_collision(X[-1][0], X[-1-j][0], i, collision_length):
                    break
                j += 1

            # 2c) Store tuples (X_i ^ X_j, (i, j)) on the table
            for l in range(0, j-1):
                for m in range(l+1, j):
                    # Check that there are no duplicate indices in tuples i and j
                    if distinct_indices(X[-1-l][1], X[-1-m][1]):
                        if X[-1-l][1][0] < X[-1-m][1][0]:
                            concat = X[-1-l][1] + X[-1-m][1]
                        else:
                            concat = X[-1-m][1] + X[-1-l][1]
                        Xc.append((xor(X[-1-l][0], X[-1-m][0]), concat))

            # 2d) Drop this set
            while j > 0:
                X.pop(-1)
                j -= 1
        # 2e) Replace previous list with new list
        X = Xc

    # k+1) Find a collision on last 2n(k+1) bits
    if DEBUG:
        print('Final round:')
        print('- Sorting list')
    X.sort(key=itemgetter(0))
    if DEBUG and VERBOSE:
        for Xi in X[-32:]:
            print('%s %s' % (print_hash(Xi[0]), Xi[1]))
    if DEBUG: print('- Finding collisions')
    solns = []
    while len(X) > 0:
        j = 1
        while j < len(X):
            if not (has_collision(X[-1][0], X[-1-j][0], k, collision_length) and
                    has_collision(X[-1][0], X[-1-j][0], k+1, collision_length)):
                break
            j += 1

        for l in range(0, j-1):
            for m in range(l+1, j):
                res = xor(X[-1-l][0], X[-1-m][0])
                if count_zeroes(res) == 8*hash_length and distinct_indices(X[-1-l][1], X[-1-m][1]):
                    if DEBUG and VERBOSE:
                        print('Found solution:')
                        print('- %s %s' % (print_hash(X[-1-l][0]), X[-1-l][1]))
                        print('- %s %s' % (print_hash(X[-1-m][0]), X[-1-m][1]))
                    if X[-1-l][1][0] < X[-1-m][1][0]:
                        solns.append(list(X[-1-l][1] + X[-1-m][1]))
                    else:
                        solns.append(list(X[-1-m][1] + X[-1-l][1]))

        # 2d) Drop this set
        while j > 0:
            X.pop(-1)
            j -= 1
    return [get_minimal_from_indices(soln, collision_length+1) for soln in solns]


def gbp_validate(digest, minimal, n, k):
    validate_params(n, k)
    if (n, k) in {(200, 9), (144, 5), (48, 5), (96, 5)}:
        return _gbp_validate_packed(digest, minimal, n, k)
    return _gbp_validate_bytewise(digest, minimal, n, k)


def _gbp_validate_packed(digest, minimal, n, k):
    """Check Core's collision prefixes directly in unpadded n-bit hash rows."""
    collision_length = n//(k+1)
    indices_per_hash_output = 512//n
    solution_width = (1 << k)*(collision_length+1)//8

    if len(minimal) != solution_width:
        print('Invalid solution length: %d (expected %d)' %
              (len(minimal), solution_width))
        return False

    index_bits = collision_length + 1
    packed_solution = int.from_bytes(minimal, 'big')
    index_mask = (1 << index_bits) - 1
    indices = [
        (packed_solution >> shift) & index_mask
        for shift in range(len(minimal) * 8 - index_bits, -1, -index_bits)
    ]
    # Global uniqueness also rules out overlap between every pair of subtrees.
    if len(set(indices)) != 1 << k:
        print('Invalid solution: duplicate indices')
        return False

    hash_width = n // 8
    rows = []
    for index in indices:
        curr_digest = digest.copy()
        hash_xi(curr_digest, index // indices_per_hash_output)
        tmp_hash = curr_digest.digest()
        start = (index % indices_per_hash_output) * hash_width
        rows.append(int.from_bytes(tmp_hash[start:start + hash_width], 'big'))

    for round_index in range(k):
        remaining_bits = n - (round_index + 1) * collision_length
        combined = []
        for row_index in range(0, len(rows), 2):
            left = rows[row_index]
            right = rows[row_index + 1]
            if (left ^ right) >> remaining_bits:
                print('Invalid solution: invalid collision length '
                      'between StepRows')
                return False
            subtree_width = 1 << round_index
            # Disjoint, already ordered child trees have different first
            # indices, so their first indices decide lexicographic order.
            left_first = indices[row_index * subtree_width]
            right_first = indices[(row_index + 1) * subtree_width]
            if right_first < left_first:
                print('Invalid solution: Index tree incorrectly ordered')
                return False
            combined.append(left ^ right)
        rows = combined

    if len(rows) != 1 or rows[0] != 0:
        print('Invalid solution: nonzero final root')
        return False

    return True


def _gbp_validate_bytewise(digest, minimal, n, k):
    collision_length = n//(k+1)
    hash_length = (k+1)*((collision_length+7)//8)
    indices_per_hash_output = 512//n
    solution_width = (1 << k)*(collision_length+1)//8

    if len(minimal) != solution_width:
        print('Invalid solution length: %d (expected %d)' % (len(minimal), solution_width))
        return False

    X = []
    for i in get_indices_from_minimal(minimal, collision_length+1):
        r = i % indices_per_hash_output
        curr_digest = digest.copy()
        hash_xi(curr_digest, i//indices_per_hash_output)
        tmp_hash = curr_digest.digest()
        X.append((expand_array(bytearray(tmp_hash[r*n//8:(r+1)*n//8]),
                               hash_length, collision_length),
                  (i,)))

    for r in range(1, k+1):
        Xc = []
        for i in range(0, len(X), 2):
            if not has_collision(X[i][0], X[i+1][0], r, collision_length):
                print('Invalid solution: invalid collision length between StepRows')
                return False
            if X[i+1][1][0] < X[i][1][0]:
                print('Invalid solution: Index tree incorrectly ordered')
                return False
            if not distinct_indices(X[i][1], X[i+1][1]):
                print('Invalid solution: duplicate indices')
                return False
            Xc.append((xor(X[i][0], X[i+1][0]), X[i][1] + X[i+1][1]))
        X = Xc

    if len(X) != 1:
        print('Invalid solution: incorrect length after end of rounds: %d' % len(X))
        return False
    if count_zeroes(X[0][0]) != 8*hash_length:
        print('Invalid solution: incorrect number of zeroes: %d' % count_zeroes(X[0][0]))
        return False
    return True


def zcash_person(n, k, personalization):
    return personalization + struct.pack('<II', n, k)


def print_hash(h):
    if type(h) == bytearray:
        return ''.join('{0:02x}'.format(x) for x in h)
    else:
        return ''.join('{0:02x}'.format(ord(x)) for x in h)


def validate_params(n, k):
    if (k >= n):
        raise ValueError('n must be larger than k')
    if (((n/(k+1))+1) >= 32):
        raise ValueError('Parameters must satisfy n/(k+1)+1 < 32')


# a bit different from https://github.com/zcash/zcash/blob/master/qa/rpc-tests/test_framework/mininode.py#L747
# since electrum is a SPV oriented and not a node
def is_gbp_valid(header, nonce, solution, equihash_params):
    # H(I||...
    digest = blake2b(digest_size=(512//equihash_params.n)*equihash_params.n//8,
                     person=zcash_person(equihash_params.n, equihash_params.k, equihash_params.personalization))
    digest.update(header[:108])
    hash_nonce(digest, nonce)
    return gbp_validate(digest, solution, equihash_params.n, equihash_params.k)
