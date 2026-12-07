#!/usr/bin/env python3
# host_ct_relay.py — dumb ciphertext relay for ML-KEM-1024 on Arduino UNO.
#
# The UNO runs ALL the crypto. This script only stores the 1568-byte ciphertext
# the UNO streams out during encapsulation, and replays it back (twice) during
# decapsulation. It performs NO cryptography.
#
# Usage:  python host_ct_relay.py COM3
#         (install pyserial first:  pip install pyserial)
#
# Protocol (see ML_KEM_1024.ino):
#   UNO -> "CT_BEGIN", then hex lines (16 bytes each), then "CT_END"   : we store ct
#   UNO -> "KENC <hex>"                                                : shared secret
#   UNO -> "CT_REWIND"                                                 : reset replay pos
#   UNO -> "NEXT"     -> we send next 16 ct bytes as a hex line
#   UNO -> "RESULT ..."                                               : done

import sys
import time

# The UNO prints an em-dash in its banner. On non-UTF-8 consoles (e.g. Windows
# cp932/Japanese) plain print() would crash with UnicodeEncodeError, so make
# stdout tolerant. See Problem Phase2-F.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import serial
except ImportError:
    print("ERROR: pyserial not installed. Run:  pip install pyserial")
    sys.exit(1)

CT_LEN = 1568

def main():
    if len(sys.argv) < 2:
        print("Usage: python host_ct_relay.py <PORT>   e.g. COM3")
        sys.exit(1)
    port = sys.argv[1]

    ser = serial.Serial(port, 115200, timeout=10)
    ser.reset_input_buffer()      # drop stale bytes from a previous session NOW,
    time.sleep(2.0)               # THEN wait for the UNO to reset and print CT_BEGIN.
                                  # (Flushing after the wait would eat CT_BEGIN — the
                                  #  UNO prints it ~1.5s after reset. See Problem Phase2-F.)

    ct = bytearray()
    pos = 0
    collecting = False
    kenc = None

    print(f"[host] listening on {port} at 115200. Waiting for the UNO...\n")

    while True:
        raw = ser.readline()
        if not raw:
            # timeout — the UNO may be mid-computation; keep waiting
            continue
        line = raw.decode(errors="replace").strip()
        if line == "":
            continue

        # Always echo what the UNO says, so the user sees the full run.
        print(f"[uno] {line}")

        if line == "CT_BEGIN":
            ct = bytearray()
            collecting = True
        elif line == "CT_END":
            collecting = False
            print(f"[host] stored ciphertext = {len(ct)} bytes "
                  f"({'OK' if len(ct)==CT_LEN else 'WRONG SIZE!'})")
        elif collecting:
            # every line here is a hex chunk of the ciphertext
            try:
                ct += bytes.fromhex(line)
            except ValueError:
                print(f"[host] WARN: non-hex line while collecting: {line!r}")
        elif line.startswith("KENC"):
            parts = line.split()
            if len(parts) == 2:
                kenc = parts[1]
                print(f"[host] K_enc = {kenc}")
        elif line == "CT_REWIND":
            pos = 0
        elif line == "NEXT":
            chunk = ct[pos:pos+16]
            pos += len(chunk)
            ser.write((chunk.hex().upper() + "\n").encode())
            ser.flush()
        elif line.startswith("RESULT"):
            print("\n[host] === run complete ===")
            break

    ser.close()

if __name__ == "__main__":
    main()
