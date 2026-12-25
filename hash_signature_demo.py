"""
Post-quantum signatures from nothing but a hash function.

RSA and elliptic-curve signatures fall to Shor's algorithm (see shor_demo.py).
Hash-based signatures do not: forging one means inverting SHA-256, and the best
known quantum attack on that (Grover) only halves the security level in bits.
This is the idea underneath SLH-DSA (SPHINCS+, NIST FIPS 205), XMSS and LMS.

The demo builds up in four steps:
  1. Hash chains        - the one-way street everything rests on
  2. Winternitz (WOTS)  - sign one message with one key
  3. A forgery          - why "one-time" really means one time
  4. A Merkle tree      - many one-time keys behind a single 32-byte public key

Standard library only. Educational: it leaves out the per-hash keys and
bitmasks real schemes use, and it is stateful, so do not use it for real.

Run:  python3 hash_signature_demo.py
"""

import hashlib
import hmac
import secrets

N = 32             # bytes per hash value
W = 16             # Winternitz parameter: each chain signs one hex digit
MSG_DIGITS = 64    # a SHA-256 digest is 64 hex digits
SUM_DIGITS = 3     # the largest checksum, 64 * 15 = 960, fits in 3 hex digits
CHAINS = MSG_DIGITS + SUM_DIGITS


def H(tag, *parts):
    """SHA-256 with a label, so hashes made for one job can't be reused in another."""
    return hashlib.sha256(tag + b"".join(parts)).digest()


# ── Step 1: hash chains ─────────────────────────────────────────────────────
def chain(value, steps):
    """Hash `value` repeatedly. Easy to walk forwards, infeasible backwards."""
    for _ in range(steps):
        value = H(b"chain", value)
    return value


# ── Step 2: Winternitz one-time signatures ──────────────────────────────────
def to_digits(message):
    """
    Split the message hash into hex digits and append a checksum.

    Anyone can walk a chain forwards, so anyone can turn a signature on digit 5
    into one on digit 6. The checksum adds up (15 - digit), so raising a message
    digit always lowers the checksum, and some chain would have to run backwards.
    """
    digits = [int(c, 16) for c in H(b"msg", message).hex()]
    checksum = sum(W - 1 - d for d in digits)
    return digits + [int(c, 16) for c in f"{checksum:0{SUM_DIGITS}x}"]


def wots_keygen(seed):
    """Secret key: the start of every chain. Public key: a hash of all the ends."""
    sk = [H(b"sk", seed, i.to_bytes(2, "big")) for i in range(CHAINS)]
    return sk, H(b"pk", *(chain(s, W - 1) for s in sk))


def wots_sign(sk, message):
    """Reveal each chain at the position given by its digit."""
    return [chain(s, d) for s, d in zip(sk, to_digits(message))]


def wots_public_from_signature(signature, message):
    """Walk each chain the rest of the way; a genuine signature lands on the key."""
    ends = (chain(s, W - 1 - d) for s, d in zip(signature, to_digits(message)))
    return H(b"pk", *ends)


# ── Step 3: what goes wrong when a one-time key is used twice ───────────────
def forge_from_reuse(signed, max_tries=200_000):
    """
    Forge a signature using only (message, signature) pairs made with one key.

    For each chain, keep the earliest value revealed. Any message whose digits
    all sit at or past those positions can be signed by hashing forwards.
    Returns (message, signature, tries), or None if no such message turned up.
    """
    all_digits = [to_digits(m) for m, _ in signed]
    best = []
    for i in range(CHAINS):
        j = min(range(len(signed)), key=lambda k: all_digits[k][i])
        best.append((all_digits[j][i], signed[j][1][i]))
    used = {m for m, _ in signed}
    for n in range(1, max_tries + 1):
        message = f"Pay Mallory ${n}".encode()
        digits = to_digits(message)
        if message not in used and all(d >= low for d, (low, _) in zip(digits, best)):
            return message, [chain(v, d - low) for d, (low, v) in zip(digits, best)], n
    return None


# ── Step 4: a Merkle tree of one-time keys ──────────────────────────────────
class MerkleSigner:
    """2**height one-time keys whose public keys are the leaves of a hash tree."""

    def __init__(self, height=4):
        self.keys = [wots_keygen(secrets.token_bytes(N)) for _ in range(2 ** height)]
        self.levels = [[H(b"leaf", pk) for _, pk in self.keys]]
        while len(self.levels[-1]) > 1:
            row = self.levels[-1]
            self.levels.append([H(b"node", row[i], row[i + 1]) for i in range(0, len(row), 2)])
        self.root = self.levels[-1][0]  # the whole public key: 32 bytes
        self.next_leaf = 0

    def sign(self, message):
        if self.next_leaf >= len(self.keys):
            raise RuntimeError("every one-time key has been used; make a new tree")
        index = self.next_leaf
        self.next_leaf += 1  # the state: never hand out this leaf again
        # One sibling per level is enough to rebuild the path up to the root.
        path = [row[(index >> level) ^ 1] for level, row in enumerate(self.levels[:-1])]
        return index, wots_sign(self.keys[index][0], message), path


def merkle_verify(root, message, signature):
    """Check a signature using nothing but the 32-byte root."""
    index, wots_sig, path = signature
    node = H(b"leaf", wots_public_from_signature(wots_sig, message))
    for sibling in path:
        node = H(b"node", sibling, node) if index & 1 else H(b"node", node, sibling)
        index >>= 1
    return hmac.compare_digest(node, root)


# ── Demo ────────────────────────────────────────────────────────────────────
def main():
    print("1. A hash chain: forwards is easy, backwards is not")
    value = secrets.token_bytes(N)
    for i in range(4):
        print(f"   step {i}: {chain(value, i).hex()[:24]}...")

    print("\n2. Winternitz one-time signature")
    message = b"Pay Alice $10"
    sk, pk = wots_keygen(secrets.token_bytes(N))
    signature = wots_sign(sk, message)
    good = wots_public_from_signature(signature, message) == pk
    tampered = wots_public_from_signature(signature, b"Pay Alice $1000") == pk
    print(f"   {CHAINS} chains, signature {CHAINS * N} bytes, public key {N} bytes")
    print(f"   {message.decode()!r} verifies: {good}")
    print(f"   same signature on 'Pay Alice $1000' verifies: {tampered}")
    assert good and not tampered

    print("\n3. Reusing the one-time key")
    print("   Each signature reveals more of every chain. The attacker keeps the")
    print("   earliest value seen and looks for a message it can reach by hashing.")
    signed = []
    reuse_works = False
    for count in range(1, 65):
        text = f"Invoice {count}".encode()
        signed.append((text, wots_sign(sk, text)))
        if count not in (1, 2, 4, 8, 16, 32, 64):
            continue
        forged = forge_from_reuse(signed, max_tries=5_000)
        if forged is None:
            print(f"   {count:2d} signatures seen: no forgery in 5,000 tries")
            continue
        fake, fake_sig, tries = forged
        reuse_works = wots_public_from_signature(fake_sig, fake) == pk
        print(f"   {count:2d} signatures seen: forged {fake.decode()!r} after {tries:,} tries, verifies: {reuse_works}")
        break
    assert reuse_works

    print("\n4. Merkle tree: many signatures, one public key")
    signer = MerkleSigner(height=4)
    print(f"   {len(signer.keys)} one-time keys, public key (root) {signer.root.hex()[:24]}...")
    for i in range(len(signer.keys)):
        text = f"Release v1.{i}".encode()
        sig = signer.sign(text)
        assert merkle_verify(signer.root, text, sig)
        assert not merkle_verify(signer.root, text + b"!", sig)
        if i < 3:
            print(f"   {text.decode()!r} signed with leaf {sig[0]}, verifies: True")
    size = (CHAINS + len(sig[2])) * N
    print(f"   ... all {len(signer.keys)} verify, all altered copies fail, about {size} bytes each")
    try:
        signer.sign(b"one more")
        raise AssertionError("signed with an exhausted tree")
    except RuntimeError as err:
        print(f"   signature {len(signer.keys) + 1}: refused ({err})")

    print("\nThe catch: this signer has to remember which leaves it has used, and")
    print("restoring an old backup would reuse one, which is step 3 again. SLH-DSA")
    print("(FIPS 205) removes the memory with a tree so large that leaves can be")
    print("picked pseudorandomly, plus few-time keys at the bottom that tolerate")
    print("an occasional repeat. The price is signatures of about 8 to 50 KB.")


if __name__ == "__main__":
    main()
