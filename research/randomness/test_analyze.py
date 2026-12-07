"""Checks analyze.py on data where the right answer is known.

    python test_analyze.py
"""
import os
import random
import unittest

from analyze import compressed_bits, markov_bit, mcv, worst_column

N = 100_000


def low_bit(data: bytes) -> list[int]:
    return [b & 1 for b in data]


class KnownData(unittest.TestCase):
    def test_constant_has_no_entropy(self) -> None:
        data = bytes(N)
        self.assertEqual(mcv(data), 0)
        self.assertEqual(markov_bit(low_bit(data)), 0)

    def test_good_random_scores_high(self) -> None:
        data = os.urandom(N)
        self.assertGreater(mcv(data), 7.5)          # not 8: sampling spread
        self.assertGreater(markov_bit(low_bit(data)), 0.97)
        self.assertGreater(compressed_bits(data), 7.9)

    def test_counter_is_caught(self) -> None:
        data = bytes(i & 255 for i in range(N))
        self.assertGreater(mcv(data), 7.5)          # frequency alone is fooled
        self.assertLess(markov_bit(low_bit(data)), 0.05)
        self.assertLess(compressed_bits(data), 0.5)

    def test_biased_bits(self) -> None:
        rng = random.Random(1)
        bits = [1 if rng.random() < 0.9 else 0 for _ in range(N)]
        self.assertAlmostEqual(mcv(bytes(bits)), 0.147, delta=0.01)
        self.assertAlmostEqual(markov_bit(bits), 0.152, delta=0.02)

    def test_restarts_that_repeat_are_caught(self) -> None:
        same = [bytes(range(64))] * 200
        self.assertEqual(worst_column(same), 200)

    def test_restarts_that_differ_pass(self) -> None:
        rows = [os.urandom(64) for _ in range(200)]
        self.assertLess(worst_column(rows), 12)


if __name__ == "__main__":
    unittest.main()
