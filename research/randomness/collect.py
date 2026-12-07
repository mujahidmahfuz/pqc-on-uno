"""Collect raw noise from the UNO running NOISE_COLLECT.

    python collect.py COM3          all three sources
    python collect.py COM3 A        one source (W, A or T)

Close Serial Monitor first. Saves one byte per sample in data/.
"""
import os
import sys
import time

import serial

# letter: (file name, how many samples)
SOURCES = {
    "A": ("pin", 100_000),
    "T": ("temp", 100_000),
    "W": ("wdt", 20_000),       # only about 60 per second: about 6 minutes
}
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def collect(port: str, letter: str) -> None:
    name, wanted = SOURCES[letter]
    path = os.path.join(DATA, name + ".bin")
    with serial.Serial(port, 115200, timeout=10) as link:   # opening resets the UNO
        if link.readline().strip() != b"READY":
            raise SystemExit("FAIL: no READY. Is NOISE_COLLECT uploaded?")
        link.write(letter.encode())
        got = bytearray()
        start = time.time()
        while len(got) < wanted:
            chunk = link.read(min(1000, wanted - len(got)))
            if not chunk:
                raise SystemExit(f"FAIL: {name} stopped after {len(got)} samples")
            got += chunk
            print(f"\r{name}: {len(got)}/{wanted}", end="", flush=True)
    with open(path, "wb") as f:
        f.write(got)
    print(f"  saved in {time.time() - start:.0f} s")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    os.makedirs(DATA, exist_ok=True)
    for letter in sys.argv[2:] or SOURCES:
        collect(sys.argv[1], letter.upper())


if __name__ == "__main__":
    main()
