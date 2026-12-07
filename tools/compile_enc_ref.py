"""compile_enc_ref.py — Compile enc_ref_test.exe with correct MSYS2 PATH."""
import subprocess, os, sys

MSYS2_BINS = [r"C:\msys64\ucrt64\bin", r"C:\msys64\usr\bin"]
env = os.environ.copy()
env["PATH"] = ";".join(MSYS2_BINS) + ";" + env.get("PATH", "")

TOOLS  = os.path.dirname(os.path.abspath(__file__))
REPO   = os.path.dirname(TOOLS)
M1     = os.path.join(REPO, "ml-kem", "ml-kem-512", "phase1", "method1_kyber512_test")
REF    = os.path.join(os.environ.get("LIBOQS_DIR", os.path.join(os.path.dirname(REPO), "liboqs")), "src", "kem", "kyber", "pqcrystals-kyber_kyber512_ref")

src = [
    os.path.join(TOOLS, "enc_ref_test.c"),
    os.path.join(M1,   "fips202.c"),
    os.path.join(REF,  "ntt.c"),
    os.path.join(REF,  "reduce.c"),
    os.path.join(REF,  "poly.c"),
    os.path.join(REF,  "polyvec.c"),
    os.path.join(REF,  "cbd.c"),
    os.path.join(REF,  "verify.c"),
    os.path.join(REF,  "symmetric-shake.c"),
    os.path.join(REF,  "indcpa.c"),
]

cmd = ["gcc"] + src + [
    "-I", REF,
    "-I", M1,
    "-I", TOOLS,   # picks up tools/avr/pgmspace.h stub
    "-DKYBER_K=2",
    "-o", os.path.join(TOOLS, "enc_ref_test.exe"),
]

print("Compiling enc_ref_test.exe ...")
r = subprocess.run(cmd, env=env, capture_output=True, text=True)
print(r.stdout)
if r.stderr: print("STDERR:", r.stderr)
if r.returncode != 0:
    print("COMPILE FAILED"); sys.exit(1)

print("Running enc_ref_test.exe ...")
r2 = subprocess.run([os.path.join(TOOLS, "enc_ref_test.exe")],
                    env=env, capture_output=True, text=True)
print(r2.stdout)
if r2.stderr: print("STDERR:", r2.stderr)
