# Post-Quantum Cryptography Research

This project explores the vulnerabilities of classical cryptography in the quantum era and demonstrates a simple RSA encryption/decryption workflow that is vulnerable to quantum attacks.

## Demo Code
The included `rsa_demo.py` shows:
- RSA key generation
- Encryption of a sample message
- Decryption of the message

```bash
python rsa_demo.py
```

## Lattice demo: Learning With Errors
`lwe_demo.py` is the post-quantum counterpart to the RSA demo. It implements
Regev's Learning With Errors (LWE) public-key scheme, the idea underneath
ML-KEM (Kyber, NIST FIPS 203), using only the Python standard library.

It shows:
- Key generation: a secret vector `s` and public noisy samples `b = A·s + e (mod q)`
- Bit-by-bit encryption and decryption of a sample message
- A correctness check over thousands of random bits
- Why the noise matters: with the errors stripped, plain Gaussian elimination
  recovers the secret; with them, the same attack fails

The parameters (n = 16, q = 3329) are deliberately tiny so the arithmetic is
readable. They are not secure.

```bash
python3 lwe_demo.py
```

## Quantum attack: Shor's algorithm, simulated
`shor_demo.py` shows why RSA (and `rsa_demo.py`) needs replacing. It simulates
Shor's factoring algorithm exactly on small numbers, using only the Python
standard library.

It shows:
- How factoring reduces to finding the order `r` of a random `a` mod `n`
- The quantum Fourier transform's output as a text histogram: sharp peaks at
  multiples of `Q/r`
- Continued fractions recovering `r` from a single measurement, then
  `gcd(a^(r/2) ± 1, n)` giving the factors of 15, 21, 35 and 77
- A toy RSA key (n = 391) being factored, its private key rebuilt and a
  ciphertext decrypted

The simulation writes out the whole quantum register (about n² values), which
is why it only works for tiny n. A quantum computer avoids exactly that cost.

```bash
python3 shor_demo.py
```

## Hash-based signatures
`hash_signature_demo.py` covers the other half of the problem: signatures. It
signs messages using nothing but SHA-256, the idea underneath SLH-DSA
(SPHINCS+, NIST FIPS 205), using only the Python standard library.

It shows:
- Hash chains, and a Winternitz one-time signature built from 67 of them
- Why the checksum is there: without it, anyone could bump a digit upwards
- A real forgery: after a one-time key signs 8 messages, the attacker can sign
  a message of their own
- A Merkle tree that puts 16 one-time keys behind one 32-byte public key

It leaves out the per-hash keys and bitmasks real schemes use, and it has to
remember which keys it has spent. It is not secure for real use.

```bash
python3 hash_signature_demo.py
```

## Key exchange: Diffie-Hellman and the hybrid fix
`dh_demo.py` covers how two strangers agree on a secret in public, why a
quantum computer breaks that, and how it is being repaired. It uses only the
Python standard library, plus the toy scheme in `lwe_demo.py`.

It shows:
- The exchange in a group small enough to follow by hand
- Baby-step giant-step recovering the secret exponent, timed as the group grows
- The same exchange in the 2048-bit group from RFC 3526, rebuilt from the
  digits of pi and checked to be a safe prime
- A man in the middle, who breaks no maths at all: key exchange needs signatures
- A hybrid exchange that mixes a Diffie-Hellman secret with an LWE one, the
  pattern TLS 1.3 now uses with X25519 and ML-KEM-768, so recorded traffic stays
  closed unless both halves fall

The toy group and the LWE parameters are tiny on purpose. They are not secure.

```bash
python3 dh_demo.py
```
