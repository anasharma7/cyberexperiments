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
