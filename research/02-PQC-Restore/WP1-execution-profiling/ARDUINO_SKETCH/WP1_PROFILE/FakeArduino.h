// Minimal stand-in for Arduino.h, ONLY for offline avr-g++ size/compile
// verification outside the Arduino IDE (no arduino-cli / core on this PC).
// Not part of the sketch when built by the real IDE -- delete/ignore then.
#ifndef FAKE_ARDUINO_H
#define FAKE_ARDUINO_H
#include <stdint.h>
#include <avr/io.h>
#include <avr/pgmspace.h>
#include <util/delay.h>

class __FlashStringHelper;
#define F(s) (reinterpret_cast<const __FlashStringHelper *>(PSTR(s)))

static inline unsigned long millis(void) { return 0; }
static inline unsigned long micros(void) { return 0; }
static inline void delay(unsigned long ms) { (void)ms; }

struct FakeSerialClass {
    void begin(unsigned long) {}
    void print(const __FlashStringHelper *) {}
    void print(unsigned long) {}
    void print(long) {}
    void print(int) {}
    void print(unsigned int) {}
    void print(char) {}
    void print(uint8_t, int) {}
    void println(const __FlashStringHelper *) {}
    void println(unsigned long) {}
    void println(long) {}
    void println(int) {}
    void println(uint16_t) {}
    void println() {}
};
static FakeSerialClass Serial;
#define HEX 16

#endif
