"""tp_link_crypto — the two ciphers TP-Link's web UI wraps its login and requests in, stdlib only.

The "encrypted LuCI" firmware (Archer C6/AX families) is public in the vendor's own web UI
(``js/libs/tpEncrypt.js``): a request body is AES-128-CBC (PKCS#7, base64) under a fresh
16-character key and IV the browser invents, and a ``sign`` — the key and IV (login only), an
MD5 of user name and password, and a length counter — is RSA-encrypted (PKCS#1 v1.5, in
53-character pieces for the 512-bit sign key) with the router's public key. The password
itself is RSA-encrypted with a second public key. Python's standard library has neither
cipher, and this project takes no third-party dependency, so both are written out here
(AES from FIPS-197, RSA encryption from RFC 8017 section 7.2). Known-answer tests pin the
AES (NIST SP 800-38A) and a private-key round trip pins the RSA.

Nothing here is constant-time or meant for anything but talking to a router on the LAN.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import Callable

BLOCK = 16


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    p = q = 1
    while True:
        # p *= 3 in GF(2^8)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        # q /= 3 in GF(2^8)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inverse = [0] * 256
    for i, value in enumerate(sbox):
        inverse[value] = i
    return sbox, inverse


_SBOX, _INV_SBOX = _build_sboxes()


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gmul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


_MUL = {n: [_gmul(i, n) for i in range(256)] for n in (2, 3, 9, 11, 13, 14)}
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _key_schedule_core(word: list[int], round_number: int) -> list[int]:
    """RotWord, SubWord and the round constant: the step every fourth word takes."""
    rotated = [_SBOX[b] for b in word[1:] + word[:1]]
    rotated[0] ^= _RCON[round_number - 1]
    return rotated


def _expand_key(key: bytes) -> list[list[int]]:
    """The 11 round keys (16 bytes each) of an AES-128 key."""
    if len(key) != 16:
        raise ValueError("only AES-128 keys (16 bytes) are used by this web UI")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        word = _key_schedule_core(words[i - 1], i // 4) if i % 4 == 0 else words[i - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], word, strict=True)])
    return [[b for word in words[r * 4 : r * 4 + 4] for b in word] for r in range(11)]


def _add_round_key(state: list[int], round_key: list[int]) -> list[int]:
    return [a ^ b for a, b in zip(state, round_key, strict=True)]


def _shift_rows(s: list[int]) -> list[int]:
    return [s[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]


def _inv_shift_rows(s: list[int]) -> list[int]:
    return [s[4 * ((c - r) % 4) + r] for c in range(4) for r in range(4)]


def _mix_columns(s: list[int]) -> list[int]:
    m2, m3 = _MUL[2], _MUL[3]
    out: list[int] = []
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = s[c : c + 4]
        out += [
            m2[a0] ^ m3[a1] ^ a2 ^ a3,
            a0 ^ m2[a1] ^ m3[a2] ^ a3,
            a0 ^ a1 ^ m2[a2] ^ m3[a3],
            m3[a0] ^ a1 ^ a2 ^ m2[a3],
        ]
    return out


def _inv_mix_columns(s: list[int]) -> list[int]:
    m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
    out: list[int] = []
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = s[c : c + 4]
        out += [
            m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3],
            m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
            m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3],
            m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3],
        ]
    return out


def _encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = _add_round_key(list(block), round_keys[0])
    for r in range(1, 10):
        state = [_SBOX[b] for b in state]
        state = _mix_columns(_shift_rows(state))
        state = _add_round_key(state, round_keys[r])
    state = _shift_rows([_SBOX[b] for b in state])
    return bytes(_add_round_key(state, round_keys[10]))


def _decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = _add_round_key(list(block), round_keys[10])
    for r in range(9, 0, -1):
        state = [_INV_SBOX[b] for b in _inv_shift_rows(state)]
        state = _inv_mix_columns(_add_round_key(state, round_keys[r]))
    state = [_INV_SBOX[b] for b in _inv_shift_rows(state)]
    return bytes(_add_round_key(state, round_keys[0]))


def pkcs7_pad(data: bytes) -> bytes:
    pad = BLOCK - len(data) % BLOCK
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK:
        raise ValueError("not a whole number of AES blocks")
    pad = data[-1]
    if not 1 <= pad <= BLOCK or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding (wrong key, or the answer is not encrypted)")
    return data[:-pad]


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-128-CBC with PKCS#7 padding."""
    if len(iv) != BLOCK:
        raise ValueError("the IV is one block (16 bytes)")
    round_keys = _expand_key(key)
    previous, out = iv, bytearray()
    padded = pkcs7_pad(plaintext)
    for i in range(0, len(padded), BLOCK):
        block = bytes(a ^ b for a, b in zip(padded[i : i + BLOCK], previous, strict=True))
        previous = _encrypt_block(block, round_keys)
        out += previous
    return bytes(out)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Inverse of :func:`aes_cbc_encrypt` (the padding is checked and removed)."""
    if len(iv) != BLOCK:
        raise ValueError("the IV is one block (16 bytes)")
    if len(ciphertext) % BLOCK:
        raise ValueError("not a whole number of AES blocks")
    round_keys = _expand_key(key)
    previous, out = iv, bytearray()
    for i in range(0, len(ciphertext), BLOCK):
        block = ciphertext[i : i + BLOCK]
        out += bytes(
            a ^ b for a, b in zip(_decrypt_block(block, round_keys), previous, strict=True)
        )
        previous = block
    return pkcs7_unpad(bytes(out))


def aes_encrypt_b64(key: str, iv: str, text: str) -> str:
    """What the web UI's ``AES.encrypt`` returns: base64 of the CBC ciphertext."""
    return base64.b64encode(aes_cbc_encrypt(key.encode(), iv.encode(), text.encode())).decode()


def aes_decrypt_b64(key: str, iv: str, data: str) -> str:
    plain = aes_cbc_decrypt(key.encode(), iv.encode(), base64.b64decode(data, validate=True))
    return plain.decode("utf-8", errors="replace")


# ── RSA (encryption only) ────────────────────────────────────────────────────
RandomBytes = Callable[[int], bytes]


def _nonzero_random(count: int, random_bytes: RandomBytes) -> bytes:
    out = b""
    while len(out) < count:
        out += bytes(b for b in random_bytes(count - len(out)) if b)
    return out[:count]


def rsa_encrypt_hex(
    message: bytes, modulus: int, exponent: int, random_bytes: RandomBytes = secrets.token_bytes
) -> str:
    """RSAES-PKCS1-v1_5 of ``message`` (at most ``len(n) - 11`` bytes), as the lower-case hex
    of a full-length block — what the web UI's ``$.su.encrypt`` returns."""
    size = (modulus.bit_length() + 7) // 8
    if len(message) > size - 11:
        raise ValueError(f"a message of {len(message)} bytes does not fit a {size * 8}-bit key")
    padding = _nonzero_random(size - len(message) - 3, random_bytes)
    block = b"\x00\x02" + padding + b"\x00" + message
    return format(pow(int.from_bytes(block, "big"), exponent, modulus), "x").zfill(size * 2)


def rsa_encrypt_pieces_hex(
    text: str, modulus: int, exponent: int, random_bytes: RandomBytes = secrets.token_bytes
) -> str:
    """``text`` cut into 53-character pieces, each encrypted and the hex strings joined — how
    the web UI signs a request (the 53 is the room a 512-bit key leaves)."""
    return "".join(
        rsa_encrypt_hex(text[i : i + 53].encode(), modulus, exponent, random_bytes)
        for i in range(0, len(text), 53)
    )
