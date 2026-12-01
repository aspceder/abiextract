'''Pure-Python Keccak-256 used for ABI selectors and event topics.'''

MASK = (1 << 64) - 1
RATE = 136

ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

ROTATIONS = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rot(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f(state: list[int]) -> list[int]:
    a = list(state)
    for rc in ROUND_CONSTANTS:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rot(a[x + 5 * y], ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        a[0] = (a[0] ^ rc) & MASK
    return a


def keccak256(data: bytes) -> bytes:
    '''Return the 32-byte Keccak-256 digest for data.'''
    state = [0] * 25
    pad_len = RATE - (len(data) % RATE)
    if pad_len == 1:
        padded = bytearray(data)
        padded.append(0x81)
    else:
        padded = bytearray(data)
        padded.append(0x01)
        padded.extend(b'\x00' * (pad_len - 2))
        padded.append(0x80)
    for offset in range(0, len(padded), RATE):
        block = padded[offset:offset + RATE]
        for i in range(RATE // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        state = _keccak_f(state)
    out = bytearray()
    while len(out) < 32:
        for i in range(RATE // 8):
            out.extend(state[i].to_bytes(8, 'little'))
            if len(out) >= 32:
                break
        if len(out) < 32:
            state = _keccak_f(state)
    return bytes(out[:32])
