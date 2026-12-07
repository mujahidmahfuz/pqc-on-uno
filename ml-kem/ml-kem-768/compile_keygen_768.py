# compile_keygen_768.py — compile keygen_tool_768.c for ML-KEM-768
#
# Uses MSYS2 gcc (same setup as compile_keygen.py for ML-KEM-512).
# Uses standalone fips202.c from method1_kyber512_test (not liboqs version).
# Uses kyber768 ref sources directly. Does NOT need full liboqs build.
#
# Usage:
#   python compile_keygen_768.py          # just compile
#   python compile_keygen_768.py --run    # compile + run, pipe to output.txt

import subprocess, os, sys

HERE    = os.path.dirname(os.path.abspath(__file__))                   # claude work/ML-KEM-768
REPO    = os.path.dirname(os.path.dirname(HERE))                       # pqc-on-uno/
KYBER   = os.path.join(os.environ.get("LIBOQS_DIR", os.path.join(os.path.dirname(REPO), "liboqs")), "src", "kem", "kyber", "pqcrystals-kyber_kyber768_ref")
METHOD1 = os.path.join(REPO, "ml-kem", "ml-kem-512", "phase1", "method1_kyber512_test")
OUT     = os.path.join(HERE, "keygen_tool_768.exe")
GCC     = r"C:\msys64\ucrt64\bin\gcc.exe"

# MSYS2 gcc needs its own bin dirs in PATH to find cc1.exe / ld.exe
env = os.environ.copy()
env["PATH"] = r"C:\msys64\ucrt64\bin;C:\msys64\usr\bin;" + env.get("PATH", "")

SOURCES = [
    os.path.join(HERE,    "keygen_tool_768.c"),
    os.path.join(METHOD1, "fips202.c"),         # standalone SHA3 — no liboqs needed
    os.path.join(KYBER,   "ntt.c"),
    os.path.join(KYBER,   "reduce.c"),
    os.path.join(KYBER,   "poly.c"),
    os.path.join(KYBER,   "polyvec.c"),
    os.path.join(KYBER,   "cbd.c"),
    os.path.join(KYBER,   "verify.c"),
    os.path.join(KYBER,   "symmetric-shake.c"),
    os.path.join(KYBER,   "indcpa.c"),
]

CMD = [GCC] + SOURCES + [
    "-DKYBER_K=3",
    "-I", KYBER,
    "-I", METHOD1,   # provides fips202.h and randombytes.h
    "-o", OUT,
]

def build():
    missing = [s for s in SOURCES if not os.path.exists(s)]
    if missing:
        print("ERROR: Missing source files:")
        for m in missing: print(f"  {m}")
        sys.exit(1)

    print("Compiling keygen_tool_768...")
    r = subprocess.run(CMD, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        print("FAILED:")
        print(r.stderr)
        sys.exit(1)
    print(f"OK -> {OUT}")

def run():
    print("\nRunning keygen_tool_768...", flush=True)
    # No capture — exe writes directly to stdout/stderr (works with > redirect too)
    r = subprocess.run([OUT], env=env)
    if r.returncode != 0:
        print("RUN FAILED (exit code %d)" % r.returncode)
        sys.exit(1)

if __name__ == "__main__":
    build()
    if "--run" in sys.argv:
        run()
    else:
        print()
        print("To generate test data:")
        print("  python compile_keygen_768.py --run > output.txt")
        print("Then copy the arrays from output.txt into k768_testdata.h")
