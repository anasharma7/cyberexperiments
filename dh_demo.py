"""
Diffie-Hellman key exchange: how it works, how it breaks, how it is being fixed.

Diffie-Hellman lets two strangers agree on a secret while everyone listens. It
(or its elliptic-curve version) sits under nearly every HTTPS connection, and
Shor's algorithm (see shor_demo.py) solves the problem it depends on.

The demo builds up in five steps:
  1. The exchange          - a tiny group where every number is readable
  2. Breaking it           - baby-step giant-step finds the secret exponent
  3. Real-size numbers     - the 2048-bit group from RFC 3526
  4. Man in the middle     - why a key exchange also needs signatures
  5. A hybrid key exchange - Diffie-Hellman plus a lattice secret, so that
                             traffic recorded today stays safe if either holds

Step 5 reuses the toy LWE scheme in lwe_demo.py. Real deployments do the same
thing with X25519 and ML-KEM-768 in TLS 1.3.

Standard library only. Educational: do not use it to protect anything.

Run:  python3 dh_demo.py
"""

import hashlib
import math
import secrets
import time

import lwe_demo

# A toy safe prime: P = 2 * ORDER + 1 with both prime. G generates the subgroup
# of prime order ORDER, so there are no small subgroups to leak the secret.
TOY_P = 2039
TOY_G = 4


# ── Step 1: the exchange ────────────────────────────────────────────────────
def keypair(p, g):
    """Secret: a random exponent. Public: g raised to it, mod p."""
    secret = secrets.randbelow((p - 1) // 2 - 1) + 1
    return secret, pow(g, secret, p)


def shared_secret(their_public, my_secret, p):
    """(g^b)^a and (g^a)^b are the same number, so both sides land on it."""
    if not 1 < their_public < p - 1:
        raise ValueError("public value out of range")  # 0, 1 and p-1 force the result
    return pow(their_public, my_secret, p)


# ── Step 2: breaking a small group ──────────────────────────────────────────
def discrete_log(g, target, p, order):
    """
    Baby-step giant-step: find x with g^x = target, in about sqrt(order) steps.

    Write x = i*m + j with m = ceil(sqrt(order)). Store every g^j (baby steps),
    then walk target * g^(-i*m) (giant steps) until it hits one of them.
    """
    m = math.isqrt(order - 1) + 1
    table, value = {}, 1
    for j in range(m):
        table.setdefault(value, j)
        value = value * g % p
    giant = pow(g, -m, p)
    value = target
    for i in range(m):
        if value in table:
            return i * m + table[value]
        value = value * giant % p
    return None


def is_prime(n, rounds=12):
    """Miller-Rabin: a composite number survives with probability < 4^-rounds."""
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def safe_prime(bits):
    """A random prime p of the given size where (p - 1) / 2 is prime too."""
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_prime(q) and is_prime(2 * q + 1):
            return 2 * q + 1


# ── Step 3: a real group ────────────────────────────────────────────────────
def pi_times_two_to(bits):
    """floor(pi * 2^bits), from Machin's formula in whole-number arithmetic."""
    guard = 64
    one = 1 << (bits + guard)

    def arctan_inverse(n):
        total = term = one // n
        k, sign = 3, -1
        while term:
            term //= n * n
            total += sign * (term // k)
            k, sign = k + 2, -sign
        return total

    return 4 * (4 * arctan_inverse(5) - arctan_inverse(239)) >> guard


def rfc3526_group14():
    """
    The standard 2048-bit group, rebuilt from its published formula.

    The middle bits come from pi: a "nothing up my sleeve" number, which shows
    that nobody picked the prime to hide a weakness in it.
    """
    p = 2**2048 - 2**1984 - 1 + 2**64 * (pi_times_two_to(1918) + 124476)
    return p, 2


# ── Steps 4 and 5: turning secrets into keys ────────────────────────────────
def derive_key(label, *parts):
    """Hash secrets into a 32-byte key. Length prefixes keep the parts distinct."""
    h = hashlib.sha256(label)
    for part in parts:
        h.update(len(part).to_bytes(4, "big") + part)
    return h.digest()


def to_bytes(number):
    return number.to_bytes((number.bit_length() + 7) // 8 or 1, "big")


def lwe_send_secret(public_key, size=16):
    """Pick a random secret and encrypt it bit by bit to an LWE public key."""
    secret = secrets.token_bytes(size)
    return secret, [lwe_demo.encrypt_bit(public_key, b) for b in lwe_demo.to_bits(secret)]


def lwe_open_secret(secret_key, ciphertext):
    return lwe_demo.from_bits([lwe_demo.decrypt_bit(secret_key, c) for c in ciphertext])


# ── Demo ────────────────────────────────────────────────────────────────────
def main():
    p, g, order = TOY_P, TOY_G, (TOY_P - 1) // 2
    print(f"1. The exchange, in a toy group (p = {p}, g = {g})")
    a, A = keypair(p, g)
    b, B = keypair(p, g)
    alice, bob = shared_secret(B, a, p), shared_secret(A, b, p)
    print(f"   Alice keeps a = {a}, sends g^a = {A}")
    print(f"   Bob   keeps b = {b}, sends g^b = {B}")
    print(f"   Alice computes {alice}, Bob computes {bob}")
    assert alice == bob

    print("\n2. An eavesdropper breaks it with baby-step giant-step")
    found = discrete_log(g, A, p, order)
    assert found == a and pow(B, found, p) == alice
    print(f"   from p, g, {A} and {B} alone: a = {found}, shared secret = {pow(B, found, p)}")
    print("   the work is about the square root of the group size:")
    for bits in (16, 24, 32):
        big_p = safe_prime(bits)
        x, X = keypair(big_p, g)
        start = time.perf_counter()
        assert discrete_log(g, X, big_p, (big_p - 1) // 2) == x
        ms = (time.perf_counter() - start) * 1000
        print(f"     {bits}-bit p: about 2^{(bits - 1) / 2:<4g} steps each way, {ms:7.2f} ms")

    print("\n3. The same exchange at real size (RFC 3526 group 14)")
    real_p, real_g = rfc3526_group14()
    assert real_p.bit_length() == 2048
    assert is_prime(real_p) and is_prime((real_p - 1) // 2)
    a, A = keypair(real_p, real_g)
    b, B = keypair(real_p, real_g)
    real_secret = shared_secret(B, a, real_p)
    assert real_secret == shared_secret(A, b, real_p)
    print(f"   p is {real_p.bit_length()} bits, rebuilt from the digits of pi, and is a safe prime")
    print(f"   shared key: {derive_key(b'dh', to_bytes(real_secret)).hex()[:32]}...")
    print("   baby-step giant-step would need about 2^1023 steps. The best known")
    print("   classical attack is far better, near 2^112 work, and still out of reach.")
    print("   Shor's algorithm would need only polynomial time.")

    print("\n4. Man in the middle: no maths broken, just nobody checking names")
    m, M = keypair(real_p, real_g)  # Mallory swaps both public values for her own
    alice_key = shared_secret(M, a, real_p)
    bob_key = shared_secret(M, b, real_p)
    assert alice_key == shared_secret(A, m, real_p)
    assert bob_key == shared_secret(B, m, real_p)
    assert alice_key != bob_key
    print("   Alice and Bob each share a key with Mallory, and none with each other.")
    print("   The fix is to sign the public values. See hash_signature_demo.py for")
    print("   signatures that survive a quantum computer.")

    print("\n5. Hybrid key exchange: Diffie-Hellman + LWE")
    a, A = keypair(p, g)  # the toy group again, so that it can really be broken
    b, B = keypair(p, g)
    lwe_secret_key, lwe_public_key = lwe_demo.keygen()      # Alice sends the public half
    bob_lwe, ciphertext = lwe_send_secret(lwe_public_key)   # Bob sends the ciphertext
    alice_lwe = lwe_open_secret(lwe_secret_key, ciphertext)
    alice_key = derive_key(b"hybrid", to_bytes(shared_secret(B, a, p)), alice_lwe)
    bob_key = derive_key(b"hybrid", to_bytes(shared_secret(A, b, p)), bob_lwe)
    assert alice_key == bob_key
    print(f"   Alice: {alice_key.hex()[:32]}...")
    print(f"   Bob:   {bob_key.hex()[:32]}...")

    # Years later, someone who recorded the traffic breaks the Diffie-Hellman half.
    recovered = pow(B, discrete_log(g, A, p, order), p)
    assert recovered == shared_secret(B, a, p)
    guess = derive_key(b"hybrid", to_bytes(recovered), secrets.token_bytes(16))
    assert guess != alice_key
    print(f"   An attacker who kept the recording breaks the DH half: {recovered}")
    print("   The key still needs the 128-bit LWE secret, so the recording stays shut.")
    print("   (At these toy sizes the LWE half could be broken too. ML-KEM could not,")
    print("   as far as anyone knows.)")


if __name__ == "__main__":
    main()
