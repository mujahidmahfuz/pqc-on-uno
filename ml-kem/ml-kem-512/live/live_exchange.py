"""Live ML-KEM-512 key exchange with the UNO.

    python live_exchange.py COM3            real board (close Serial Monitor first)
    python live_exchange.py --sim X.ino.elf the same sketch in the emulator

The PC side uses kyber-py, an ML-KEM written by other people (not our code).
The PC only plays the other party: the UNO does all of its own crypto.
"""
import os
import subprocess
import sys
from typing import Protocol

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "vendor"))
from kyber_py.ml_kem import ML_KEM_512  # noqa: E402

ROUNDS = 3          # honest rounds, then one tampered round
CHUNK = 32
CT_BYTES = 768


class Link(Protocol):
    """What the exchange needs from a connection."""

    def read(self) -> bytes: ...
    def write(self, data: bytes) -> None: ...
    def close(self) -> None: ...


class Board:
    """Real UNO on a serial port."""

    def __init__(self, port: str) -> None:
        import serial
        self.link = serial.Serial(port, 115200, timeout=30)  # opening resets the UNO

    def read(self) -> bytes:
        b = self.link.read(1)
        if not b:
            raise SystemExit("FAIL: the UNO sent nothing for 30 s")
        return b

    def write(self, data: bytes) -> None:
        self.link.write(data)

    def close(self) -> None:
        self.link.close()


class Sim:
    """The compiled sketch running in the emulator."""

    def __init__(self, elf: str) -> None:
        js = os.path.join(HERE, "sim_live.js")
        self.proc = subprocess.Popen(["node", js, elf], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, bufsize=0)

    def read(self) -> bytes:
        b = self.proc.stdout.read(1)
        if not b:
            raise SystemExit("FAIL: the emulator stopped")
        return b

    def write(self, data: bytes) -> None:
        self.proc.stdin.write(data)

    def close(self) -> None:
        self.proc.kill()


def line_starting(dev: Link, prefix: str) -> str:
    """Read lines until one starts with prefix; return the rest of it."""
    while True:
        line = bytearray()
        while not line.endswith(b"\n"):
            line += dev.read()
        text = line.decode("ascii", "replace").strip()
        if text.startswith(prefix):
            return text[len(prefix):]


def send_ciphertext(dev: Link, ct: bytes) -> None:
    for at in range(0, CT_BYTES, CHUNK):
        while dev.read() != b"?":
            pass
        dev.write(ct[at:at + CHUNK])


def one_round(dev: Link, ek: bytes, tamper: bool) -> bool:
    key, ct = ML_KEM_512.encaps(ek)          # fresh randomness every time
    if tamper:
        ct = bytes([ct[0] ^ 1]) + ct[1:]
    send_ciphertext(dev, ct)
    uno_key = bytes.fromhex(line_starting(dev, "K "))
    bad = int(line_starting(dev, "BAD "))
    ms = line_starting(dev, "MS ")
    ram = line_starting(dev, "RAM ")
    same = uno_key == key
    ok = (not same and bad == 1) if tamper else (same and bad == 0)
    print(f"{'tampered' if tamper else 'honest  '}  PC  K = {key.hex()[:32]}...")
    print(f"          UNO K = {uno_key.hex()[:32]}...  keys {'MATCH' if same else 'DIFFER'}"
          f"  bad={bad}  {ms} ms  untouched RAM {ram} B  -> {'PASS' if ok else 'FAIL'}")
    return ok


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--sim":
        dev = Sim(sys.argv[2])
    elif len(sys.argv) == 2:
        dev = Board(sys.argv[1])
    else:
        raise SystemExit(__doc__)

    try:
        print("waiting for the UNO's public key...")
        ek = bytes.fromhex(line_starting(dev, "EK "))
        print(f"public key: {len(ek)} bytes, starts {ek.hex()[:16]}")
        results = [one_round(dev, ek, tamper=False) for _ in range(ROUNDS)]
        results.append(one_round(dev, ek, tamper=True))
    finally:
        dev.close()

    passed = all(results)
    print("ALL PASS" if passed else "SOME ROUNDS FAILED")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
