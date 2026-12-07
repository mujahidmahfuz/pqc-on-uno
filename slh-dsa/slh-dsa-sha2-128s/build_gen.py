# build_gen.py — compile gen_slh_testdata.c against the slhdsa-c reference.
#   python build_gen.py          # compile
#   python build_gen.py --run    # compile + run, writes ML_KEM-style testdata to stdout
# Redirect stdout to capture the header:
#   python build_gen.py --run > slh_testdata_gen.txt
import subprocess, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))   # pqc-on-uno/
REF  = os.path.join(os.environ.get("LIBOQS_DIR", os.path.join(os.path.dirname(REPO), "liboqs")), "src", "sig", "slh_dsa", "slh_dsa_c")
SHIM = os.path.join(HERE, "shim")
OUT  = os.path.join(HERE, "gen_slh_testdata.exe")
GCC  = r"C:\msys64\ucrt64\bin\gcc.exe"

env = os.environ.copy()
env["PATH"] = r"C:\msys64\ucrt64\bin;C:\msys64\usr\bin;" + env.get("PATH", "")

SOURCES = [
    os.path.join(HERE, "gen_slh_testdata.c"),
    os.path.join(REF,  "slh_dsa.c"),
    os.path.join(REF,  "slh_sha2.c"),
    os.path.join(REF,  "sha2_256.c"),
    os.path.join(REF,  "sha2_512.c"),
]
CMD = [GCC, "-O2"] + SOURCES + ["-I", REF, "-I", SHIM, "-o", OUT]

def build():
    miss = [s for s in SOURCES if not os.path.exists(s)]
    if miss:
        print("MISSING:", *miss, sep="\n  "); sys.exit(1)
    r = subprocess.run(CMD, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        print("COMPILE FAILED:\n" + r.stderr); sys.exit(1)
    print("OK ->", OUT, file=sys.stderr)

if __name__ == "__main__":
    build()
    if "--run" in sys.argv:
        subprocess.run([OUT], env=env)
