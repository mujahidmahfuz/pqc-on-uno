"""How much real randomness is in the samples? (one byte per sample)

    python analyze.py data/wdt.bin data/pin.bin data/temp.bin

Uses two of the ten estimators of NIST SP 800-90B (most common value, 6.3.1,
and Markov, 6.3.3) plus a compression check. The standard takes the LOWEST of
all ten, so every number here is an UPPER limit: the truth can only be lower.
"""
import lzma
import math
import os
import sys
from collections import Counter


def mcv(symbols: bytes) -> float:
    """Most common value estimate, in bits per symbol."""
    n = len(symbols)
    p = max(Counter(symbols).values()) / n
    upper = min(1.0, p + 2.576 * math.sqrt(p * (1 - p) / (n - 1)))
    return abs(math.log2(upper))


def _log(p: float) -> float:
    return math.log2(p) if p > 0 else -math.inf


def markov_bit(bits: list[int]) -> float:
    """Markov estimate for a string of 0/1, in bits per bit."""
    pairs = Counter(zip(bits, bits[1:]))
    p1 = sum(bits) / len(bits)
    t = {}
    for a in (0, 1):
        total = pairs[(a, 0)] + pairs[(a, 1)]
        for b in (0, 1):
            t[a, b] = pairs[(a, b)] / total if total else 0.0
    l0, l1 = _log(1 - p1), _log(p1)
    t00, t01, t10, t11 = (_log(t[k]) for k in ((0, 0), (0, 1), (1, 0), (1, 1)))
    paths = (                       # the likeliest 128-bit strings
        l0 + 127 * t00,
        l0 + 64 * t01 + 63 * t10,
        l0 + t01 + 126 * t11,
        l1 + t10 + 126 * t00,
        l1 + 64 * t10 + 63 * t01,
        l1 + 127 * t11,
    )
    return min(abs(max(paths)) / 128, 1.0)


def compressed_bits(data: bytes) -> float:
    """Bits per sample after strong compression (finds repeating patterns)."""
    return len(lzma.compress(data, preset=9)) * 8 / len(data)


def worst_column(rows: list[bytes]) -> int:
    """rows = one sample string per restart. For each position, how often does
    the commonest value appear across restarts? Returns the worst position."""
    return max(Counter(column).most_common(1)[0][1] for column in zip(*rows))


def report(path: str) -> None:
    with open(path, "rb") as f:
        data = f.read()
    print(f"\n{path}: {len(data)} samples, {len(set(data))} different values")
    print(f"  whole byte : most-common {mcv(data):.2f}   compressed "
          f"{compressed_bits(data):.2f}   (bits out of 8)")
    perfect = os.urandom(len(data))
    print(f"  (reference: perfect random of this length scores {mcv(perfect):.2f}"
          f"   {compressed_bits(perfect):.2f})")
    for bit in range(4):
        bits = [(b >> bit) & 1 for b in data]
        print(f"  bit {bit}      : most-common {mcv(bytes(bits)):.3f}   "
              f"Markov {markov_bit(bits):.3f}   ones {sum(bits) / len(bits):.3f}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for name in sys.argv[1:]:
        report(name)
