"""
Learning With Errors (LWE): a toy post-quantum encryption scheme.

RSA (see rsa_demo.py) is safe only while factoring is hard, and Shor's
algorithm lets a large quantum computer factor quickly. Lattice-based
schemes such as ML-KEM (Kyber, standardised as FIPS 203) rest on a
different problem, Learning With Errors, for which no efficient quantum
algorithm is known.

The LWE problem, informally:
    You are given many pairs (a_i, b_i) where a_i is a random vector mod q
    and b_i = <a_i, s> + e_i (mod q) for a secret vector s and a SMALL
    random error e_i. Recover s.
Without the errors this is just linear algebra (Gaussian elimination).
With them, every known classical and quantum attack takes exponential time
once the dimension n is large enough.

This file implements Regev's original (2005) public-key scheme, one bit at
a time, using only the Python standard library. The parameters are far too
small to be secure: they are chosen so the arithmetic is easy to follow.

Run:
    python3 lwe_demo.py
"""

import random
import secrets

# ── Parameters ──────────────────────────────────────────────────────────────
N = 16          # secret dimension (real schemes use hundreds)
Q = 3329        # modulus (the same prime ML-KEM uses)
M = 64          # number of public samples
ERROR_BOUND = 2 # each error is drawn uniformly from [-2, 2]

rng = secrets.SystemRandom()


def small_error():
    return rng.randint(-ERROR_BOUND, ERROR_BOUND)


def dot(u, v):
    return sum(x * y for x, y in zip(u, v)) % Q


# ── Key generation ──────────────────────────────────────────────────────────
def keygen():
    """Secret: a random vector s. Public: M noisy samples (a_i, <a_i,s>+e_i)."""
    s = [rng.randrange(Q) for _ in range(N)]
    A = [[rng.randrange(Q) for _ in range(N)] for _ in range(M)]
    b = [(dot(row, s) + small_error()) % Q for row in A]
    return s, (A, b)


# ── Encryption of one bit ───────────────────────────────────────────────────
def encrypt_bit(public_key, bit):
    """
    Pick a random subset of the public samples and add them up.
    The sum is still a valid noisy sample (errors add, but stay small).
    Encode the bit by shifting b by q/2: far from 0 means 1, near 0 means 0.
    """
    A, b = public_key
    subset = [i for i in range(M) if rng.random() < 0.5]
    u = [sum(A[i][j] for i in subset) % Q for j in range(N)]
    v = (sum(b[i] for i in subset) + bit * (Q // 2)) % Q
    return u, v


# ── Decryption of one bit ───────────────────────────────────────────────────
def decrypt_bit(secret, ciphertext):
    """
    v - <u, s> = (sum of small errors) + bit * q/2  (mod q).
    The accumulated error is at most M * ERROR_BOUND = 128, well under q/4,
    so we round: closer to 0 means 0, closer to q/2 means 1.
    """
    u, v = ciphertext
    d = (v - dot(u, secret)) % Q
    return 1 if Q // 4 < d < 3 * Q // 4 else 0


# ── Helpers for whole messages ──────────────────────────────────────────────
def to_bits(data: bytes):
    return [(byte >> k) & 1 for byte in data for k in range(7, -1, -1)]


def from_bits(bits):
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def noise_matters(public_key, secret):
    """
    Show why the error term is the whole point. If we strip the errors from
    the public key, the secret falls out of plain linear algebra mod q.
    """
    A, b = public_key
    b_clean = [dot(row, secret) for row in A]
    clean = solve_mod_q([row[:] for row in A[:N]], b_clean[:N])
    noisy = solve_mod_q([row[:] for row in A[:N]], b[:N])
    return clean == secret, noisy == secret


def solve_mod_q(rows, rhs):
    """Gaussian elimination over the integers mod the prime Q."""
    n = len(rows[0])
    aug = [row + [r] for row, r in zip(rows, rhs)]
    pivot_row = 0
    for col in range(n):
        pivot = next((r for r in range(pivot_row, len(aug)) if aug[r][col]), None)
        if pivot is None:
            return None
        aug[pivot_row], aug[pivot] = aug[pivot], aug[pivot_row]
        inv = pow(aug[pivot_row][col], -1, Q)
        aug[pivot_row] = [(x * inv) % Q for x in aug[pivot_row]]
        for r in range(len(aug)):
            if r != pivot_row and aug[r][col]:
                f = aug[r][col]
                aug[r] = [(x - f * y) % Q for x, y in zip(aug[r], aug[pivot_row])]
        pivot_row += 1
    return [aug[i][n] for i in range(n)]


def main():
    print("Toy LWE (Regev) encryption")
    print(f"  n = {N}, q = {Q}, m = {M}, errors in [-{ERROR_BOUND}, {ERROR_BOUND}]\n")

    secret, public_key = keygen()
    A, b = public_key
    print("Public sample 0:")
    print(f"  a_0 = {A[0][:6]} ...")
    print(f"  b_0 = {b[0]}   (= <a_0, s> + small error)\n")

    message = b"Post-Quantum Cryptography Demo"
    bits = to_bits(message)
    ciphertexts = [encrypt_bit(public_key, bit) for bit in bits]
    print(f"Encrypted {len(message)} bytes as {len(ciphertexts)} ciphertexts.")
    u0, v0 = ciphertexts[0]
    print(f"  first ciphertext: u = {u0[:6]} ..., v = {v0}")
    print(f"  size: {len(ciphertexts) * (N + 1) * 2} bytes vs {len(message)} bytes of plaintext\n")

    decrypted = from_bits([decrypt_bit(secret, c) for c in ciphertexts])
    print("Decrypted:", decrypted.decode())
    assert decrypted == message, "decryption failed"

    trials = 2000
    ok = sum(decrypt_bit(secret, encrypt_bit(public_key, bit)) == bit
             for bit in (random.getrandbits(1) for _ in range(trials)))
    print(f"Correctness check: {ok}/{trials} random bits decrypted correctly.\n")

    print("Why the noise matters:")
    clean_ok, noisy_ok = noise_matters(public_key, secret)
    print("  Errors stripped, Gaussian elimination recovers s:", "yes" if clean_ok else "no")
    print("  Real noisy public key, same attack recovers s:   ", "yes" if noisy_ok else "no")
    print("  The small errors get multiplied up by elimination into garbage.")
    print("  At real sizes, finding s is a hard lattice problem, even for a")
    print("  quantum computer (as far as anyone knows).")


if __name__ == "__main__":
    main()
