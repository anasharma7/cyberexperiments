"""
Shor's algorithm, simulated: why a quantum computer breaks RSA.

rsa_demo.py encrypts with RSA, whose security rests on one assumption:
given n = p * q, finding p and q is too slow. Peter Shor showed in 1994
that a quantum computer can factor n in polynomial time. This file walks
through his algorithm on numbers small enough to simulate exactly with
the Python standard library, then uses it to break a toy RSA key.

The idea in four steps:
  1. Factoring reduces to ORDER FINDING. Pick a random a < n. Its order r
     is the smallest r > 0 with a^r = 1 (mod n). If r is even and
     a^(r/2) is not -1 (mod n), then gcd(a^(r/2) - 1, n) is a factor.
  2. Order finding is PERIOD FINDING: f(x) = a^x mod n repeats every r.
  3. A quantum computer evaluates f on every x at once (superposition),
     measures f, and is left with the evenly spaced inputs x0, x0+r, ...
     A quantum Fourier transform (QFT) turns that spacing into sharp peaks
     near multiples of Q/r, where Q = 2^t is the register size.
  4. Measuring gives some y near j*Q/r. Continued fractions recover r from
     y/Q classically.

Only step 3 needs quantum hardware. Here it is simulated by writing out
the whole register, which costs about n^2 work: fine for n = 391, hopeless
for a 2048-bit RSA modulus. That gap is the quantum speedup.

Run:
    python3 shor_demo.py
"""

import math
import random
from fractions import Fraction

rng = random.Random()


# ── Step 3: the quantum part, simulated exactly ─────────────────────────────
def register_bits(n):
    """Shor's choice: Q = 2^t with n^2 <= Q < 2n^2, so peaks are sharp enough."""
    return (n * n - 1).bit_length()


def measurement_distribution(a, n, t):
    """
    Return (Q, probs): the probability of each outcome y after
      |x>|0>  ->  sum_x |x>|a^x mod n>  ->  measure 2nd register  ->  QFT.

    After measuring the second register, the first holds every x with
    a^x = that value: an arithmetic progression x0, x0 + r, ... (m terms).
    The QFT amplitude of y is a geometric sum over that progression, whose
    squared size has the closed form
        P(y) = sin^2(pi m r y / Q) / (Q m sin^2(pi r y / Q)).
    The spacing r appears here only because it is the real shape of the
    quantum state; the classical post-processing below never sees it.
    """
    Q = 1 << t
    # Evaluate f(x) = a^x mod n for every x: the superposition, written out.
    values = []
    v = 1
    for _ in range(Q):
        values.append(v)
        v = v * a % n
    measured = values[rng.randrange(Q)]
    xs = [x for x in range(Q) if values[x] == measured]
    m = len(xs)
    step = xs[1] - xs[0] if m > 1 else Q

    probs = []
    for y in range(Q):
        theta = math.pi * step * y / Q
        s = math.sin(theta)
        if abs(s) < 1e-12:
            probs.append(m / Q)  # every term in phase: a full peak
        else:
            probs.append(math.sin(m * theta) ** 2 / (Q * m * s * s))
    total = sum(probs)
    return Q, [p / total for p in probs]


def quantum_sample(a, n):
    """Run the simulated circuit once and return (y, Q)."""
    Q, probs = measurement_distribution(a, n, register_bits(n))
    y = rng.choices(range(Q), weights=probs)[0]
    return y, Q


# ── Step 4: classical post-processing ───────────────────────────────────────
def order_from_measurement(y, Q, a, n):
    """
    y/Q is close to j/r for some j. The best fraction with denominator
    below n (continued fractions, via Fraction.limit_denominator) gives r,
    or a divisor of r when j and r share a factor, so try small multiples.
    """
    if y == 0:
        return None
    r0 = Fraction(y, Q).limit_denominator(n - 1).denominator
    for k in range(1, 7):
        if pow(a, k * r0, n) == 1:
            return k * r0
    return None


# ── Steps 1 and 2: factoring by order finding ───────────────────────────────
def shor_factor(n, verbose=True, max_tries=30):
    """Return a nontrivial factor of an odd composite n."""
    attempt = 0
    while attempt < max_tries:
        a = rng.randrange(2, n - 1)
        if math.gcd(a, n) > 1:
            # A lucky guess that already shares a factor. A real run would
            # stop here; the demo skips it so every run shows the quantum step.
            continue
        attempt += 1
        y, Q = quantum_sample(a, n)
        r = order_from_measurement(y, Q, a, n)
        if r is None:
            if verbose:
                print(f"  try {attempt}: a = {a}, measured y = {y}/{Q}: no period found, retry")
            continue
        if r % 2:
            if verbose:
                print(f"  try {attempt}: a = {a}, order r = {r} is odd, retry")
            continue
        if pow(a, r // 2, n) == n - 1:
            if verbose:
                print(f"  try {attempt}: a = {a}, order r = {r} but a^(r/2) = -1 (mod n), retry")
            continue
        half = pow(a, r // 2, n)
        for g in (math.gcd(half - 1, n), math.gcd(half + 1, n)):
            if 1 < g < n:
                if verbose:
                    print(f"  try {attempt}: a = {a}, measured y = {y}/{Q} -> order r = {r}")
                    print(f"           gcd({a}^{r // 2} - 1, {n}) and gcd({a}^{r // 2} + 1, {n}) give {g} x {n // g}")
                return g
    raise RuntimeError("no factor found; try again")


# ── Showing the peaks ───────────────────────────────────────────────────────
def show_peaks(a, n, width=48, bins=16):
    """Print a text histogram of the QFT output for one run."""
    Q, probs = measurement_distribution(a, n, register_bits(n))
    order = next(r for r in range(1, n) if pow(a, r, n) == 1)
    per_bin = Q // bins
    grouped = [sum(probs[i * per_bin:(i + 1) * per_bin]) for i in range(bins)]
    top = max(grouped)
    print(f"  Q = {Q}, true order of {a} mod {n} is r = {order}, so peaks sit at multiples of Q/r = {Q / order:g}")
    for i, p in enumerate(grouped):
        bar = "#" * round(width * p / top)
        print(f"  y {i * per_bin:5d}-{(i + 1) * per_bin - 1:5d} | {bar}")


# ── Breaking a toy RSA key ──────────────────────────────────────────────────
def break_toy_rsa():
    p, q = 17, 23  # tiny primes: real RSA uses two ~1024-bit primes
    n = p * q
    e = 3
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    message = "PQC NOW"
    cipher = [pow(ord(ch), e, n) for ch in message]
    print(f"  public key (n, e) = ({n}, {e}); the attacker sees only this and the ciphertext")
    print(f"  ciphertext: {cipher}")

    print("  running Shor on n ...")
    f = shor_factor(n)
    p2, q2 = f, n // f
    d2 = pow(e, -1, (p2 - 1) * (q2 - 1))
    recovered = "".join(chr(pow(c, d2, n)) for c in cipher)
    print(f"  factors {p2} x {q2} -> private exponent d = {d2} (real d = {d})")
    print(f"  decrypted: {recovered!r}")
    assert recovered == message


def main():
    print("1. The quantum Fourier transform turns a period into peaks")
    print("   (one run of a = 7, n = 15; only these few y values are ever measured)\n")
    show_peaks(7, 15)

    print("\n2. Factoring small numbers by order finding")
    for n in (15, 21, 35, 77):
        print(f" n = {n}")
        f = shor_factor(n)
        assert n % f == 0 and 1 < f < n
        print(f"  => {n} = {f} x {n // f}\n")

    print("3. Breaking a toy RSA key")
    break_toy_rsa()

    print("\nWhy this matters: the classical simulation above wrote out all Q ~ n^2")
    print("register values. For RSA-2048 that is ~2^4096 numbers, impossible. A")
    print("quantum computer holds them in superposition with ~4,000 logical qubits,")
    print("which is why NIST standardised lattice schemes (see lwe_demo.py) to")
    print("replace RSA before such machines exist.")


if __name__ == "__main__":
    main()
