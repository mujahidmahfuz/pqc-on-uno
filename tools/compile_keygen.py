# compile_keygen.py
# Run this script to compile keygen_tool.c on Windows.
# It fixes the MSYS2 PATH issue so gcc can find its helper binaries.
#
# Usage:  python compile_keygen.py
# Output: keygen_tool.exe in this folder, then run it to get test data.

import subprocess, os, sys

REPO   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))          # pqc-on-uno/
KYBER  = os.path.join(os.environ.get("LIBOQS_DIR", os.path.join(os.path.dirname(REPO), "liboqs")), "src", "kem", "kyber", "pqcrystals-kyber_kyber512_ref")
M1     = os.path.join(REPO, "ml-kem", "ml-kem-512", "phase1", "method1_kyber512_test")
TOOLS  = os.path.join(REPO, "tools")
OUT    = os.path.join(TOOLS, "keygen_tool.exe")

# MSYS2 gcc needs its own bin dirs in PATH to find cc1.exe / ld.exe
env = os.environ.copy()
env["PATH"] = r"C:\msys64\ucrt64\bin;C:\msys64\usr\bin;" + env.get("PATH", "")

files = [
    os.path.join(TOOLS, "keygen_tool.c"),
    os.path.join(M1,    "fips202.c"),       # standalone SHA3 — does NOT need liboqs
    os.path.join(KYBER, "ntt.c"),
    os.path.join(KYBER, "reduce.c"),
    os.path.join(KYBER, "poly.c"),
    os.path.join(KYBER, "polyvec.c"),
    os.path.join(KYBER, "cbd.c"),
    os.path.join(KYBER, "verify.c"),
    os.path.join(KYBER, "symmetric-shake.c"),
    os.path.join(KYBER, "indcpa.c"),
]

cmd = [r"C:\msys64\ucrt64\bin\gcc.exe"] + files + [
    "-DKYBER_K=2",
    "-I" + KYBER,
    "-I" + M1,
    "-o", OUT,
]

print("Compiling keygen_tool...")
r = subprocess.run(cmd, capture_output=True, text=True, env=env)
if r.returncode != 0:
    print("FAILED:")
    print(r.stderr)
    sys.exit(1)

print("OK ->", OUT)
print()
print("Now run:")
print("  python -c \"import subprocess,os; env=os.environ.copy(); env['PATH']=r'C:\\\\msys64\\\\ucrt64\\\\bin;'+env['PATH']; r=subprocess.run([r'" + OUT + "'],capture_output=True,text=True,env=env); print(r.stdout)\"")
print()
print("Or simply:")
print("  python run_keygen.py   (if it exists next to this file)")
