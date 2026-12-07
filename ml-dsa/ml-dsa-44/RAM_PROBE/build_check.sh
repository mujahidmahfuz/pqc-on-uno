#!/bin/bash
# build_check.sh - build RAM_PROBE exactly like the Arduino IDE (core + -flto),
# print the real flash/RAM numbers, and run the PC math test.
# Usage:  bash build_check.sh <scratch_dir>      (scratch_dir must have NO spaces)
set -e
SCR="${1:?give a scratch dir without spaces}"
HERE="$(cd "$(dirname "$0")" && pwd)"; SK="$HERE/RAM_PROBE"
A15="${ARDUINO15:-$HOME/AppData/Local/Arduino15}/packages/arduino"
BIN="$(ls -d "$A15"/tools/avr-gcc/*/bin | head -1)"
CORE="$(ls -d "$A15"/hardware/avr/*/cores/arduino | head -1)"
VAR="$(ls -d "$A15"/hardware/avr/*/variants/standard | head -1)"
export PATH="/c/msys64/ucrt64/bin:$PATH"     # Anaconda DLLs on PATH break PC gcc otherwise

mkdir -p "$SCR/src" "$SCR/core" "$SCR/pc/avr"
cp "$SK"/{mld.c,mld.h,fips202.c,fips202.h,zetas.h,testdata.h} "$HERE/pc_test.c" "$SCR/src/"
cp "$SK/RAM_PROBE.ino" "$SCR/src/RAM_PROBE.cpp"

F="-mmcu=atmega328p -DF_CPU=16000000L -DARDUINO=10808 -DARDUINO_AVR_UNO -DARDUINO_ARCH_AVR -I$CORE -I$VAR"
CF="-Os -w -ffunction-sections -fdata-sections -flto -fno-fat-lto-objects"
echo "== core"
for f in "$CORE"/*.c;   do "$BIN/avr-gcc" -c -std=gnu11 $CF $F "$f" -o "$SCR/core/$(basename "$f").o"; done
for f in "$CORE"/*.cpp; do "$BIN/avr-g++" -c -std=gnu++11 -fpermissive -fno-exceptions -fno-threadsafe-statics $CF $F "$f" -o "$SCR/core/$(basename "$f").o"; done
rm -f "$SCR/core.a"; "$BIN/avr-gcc-ar" rcs "$SCR/core.a" "$SCR/core"/*.o

echo "== sketch (LTO, like the IDE)"
cd "$SCR/src"
"$BIN/avr-g++" -c -std=gnu++11 -fpermissive -fno-exceptions -fno-threadsafe-statics $CF $F -I. RAM_PROBE.cpp -o RAM_PROBE.o
for c in mld fips202; do "$BIN/avr-gcc" -c -std=gnu11 $CF $F -I. $c.c -o $c.o; done
"$BIN/avr-gcc" -Wall -Wextra -Os -flto -fuse-linker-plugin -Wl,--gc-sections -mmcu=atmega328p \
  -o "$SCR/probe.elf" RAM_PROBE.o mld.o fips202.o "$SCR/core.a" -lm
"$BIN/avr-size" -A "$SCR/probe.elf" | grep -E "^\.(text|data|bss)"
echo "-- biggest RAM symbols"
"$BIN/avr-nm" -S --size-sort -t d "$SCR/probe.elf" | grep -E " [bBdD] " | tail -12
echo "-- end of globals (_end) and RAMEND"
"$BIN/avr-nm" "$SCR/probe.elf" | grep -E " _end$| __bss_end$"

echo "== static stack frames (non-LTO, -fstack-usage; upper bound per function)"
for c in mld fips202 RAM_PROBE; do
  ext=c; [ $c = RAM_PROBE ] && ext=cpp
  drv=avr-gcc; [ $ext = cpp ] && drv=avr-g++
  "$BIN/$drv" -c -Os -w -fstack-usage -ffunction-sections -fdata-sections $F -I. $c.$ext -o su_$c.o
done
cat su_*.su | sed 's/^[^:]*:[0-9]*:[0-9]*://' | sort -t$'\t' -k2 -n -r | head -12

echo "== PC math test"
cp "$HERE/../../../tools/avr/pgmspace.h" "$SCR/pc/avr/"
cp "$SCR/src"/{mld.c,mld.h,fips202.c,fips202.h,zetas.h,pc_test.c} "$SCR/pc/"
cd "$SCR/pc" && gcc -O1 -Wall -Wextra -I. -o pc_test.exe pc_test.c mld.c fips202.c && ./pc_test.exe
