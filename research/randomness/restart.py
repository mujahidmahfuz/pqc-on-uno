"""Does the watchdog noise repeat after a reset? (UNO runs NOISE_COLLECT)

    python restart.py COM3

Resets the board 200 times and takes the first 64 samples each time.
Note: this is a reset, not a power-off. Saves data/restart.bin.
"""
import os
import sys

import serial

from analyze import worst_column

RESTARTS = 200
SAMPLES = 64
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def one_run(port: str) -> bytes:
    with serial.Serial(port, 115200, timeout=10) as link:   # opening resets the UNO
        if link.readline().strip() != b"READY":
            raise SystemExit("FAIL: no READY. Is NOISE_COLLECT uploaded?")
        link.write(b"W")
        got = link.read(SAMPLES)
    if len(got) != SAMPLES:
        raise SystemExit(f"FAIL: only {len(got)} samples")
    return got


def steps(row: bytes) -> bytes:
    """Differences between neighbouring samples."""
    return bytes((b - a) & 255 for a, b in zip(row, row[1:]))


def describe(label: str, rows: list[bytes]) -> None:
    perfect = [os.urandom(len(rows[0])) for _ in rows]
    print(f"{label:12} worst position: same value in {worst_column(rows)} of "
          f"{len(rows)} runs (perfect random: about {worst_column(perfect)})")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    os.makedirs(DATA, exist_ok=True)
    rows = []
    for n in range(RESTARTS):
        rows.append(one_run(sys.argv[1]))
        print(f"\rrestart {n + 1}/{RESTARTS}", end="", flush=True)
    print()
    with open(os.path.join(DATA, "restart.bin"), "wb") as f:
        f.write(b"".join(rows))

    describe("samples", rows)
    describe("differences", [steps(r) for r in rows])
    print(f"first sample : {len(set(r[0] for r in rows))} different values")
    print(f"identical runs (first 4 samples): "
          f"{len(rows) - len(set(r[:4] for r in rows))}")


if __name__ == "__main__":
    main()
