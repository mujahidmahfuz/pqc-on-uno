// Raw noise collector for the Arduino UNO R3. NOT a random generator:
// it only sends raw samples to the PC so we can measure how good they are.
//
// Send one letter, then it streams one byte per sample, for ever:
//   W = watchdog timer jitter  (RC clock measured with the crystal clock)
//   A = pin A0 with NOTHING connected
//   T = internal temperature sensor
//
// Use collect.py. Serial 115200.

#include <avr/interrupt.h>
#include <avr/wdt.h>

volatile uint8_t g_sample;
volatile bool g_ready;
char g_source;

// Watchdog fires about every 16 ms. Note where the fast timer is right then.
ISR(WDT_vect) {
  g_sample = TCNT1L;
  g_ready = true;
}

void startWatchdog() {
  Serial.flush();
  TIMSK0 = 0;                          // stop the millis() interrupt
  TCCR1A = 0;
  TCCR1B = _BV(CS10);                  // Timer1 counts at 16 MHz
  cli();
  wdt_reset();
  MCUSR &= ~_BV(WDRF);
  WDTCSR |= _BV(WDCE) | _BV(WDE);
  WDTCSR = _BV(WDIE);                  // interrupt only, never reset
  sei();
}

uint8_t watchdogSample() {
  while (!g_ready) {}
  g_ready = false;
  return g_sample;
}

uint16_t adcRead() {
  ADCSRA |= _BV(ADSC);
  while (ADCSRA & _BV(ADSC)) {}
  return ADC;
}

void setup() {
  Serial.begin(115200);
  Serial.println(F("READY"));
  while (!Serial.available()) {}
  g_source = Serial.read();

  if (g_source == 'W') {
    startWatchdog();
    return;
  }
  if (g_source == 'T') ADMUX = _BV(REFS1) | _BV(REFS0) | _BV(MUX3);  // sensor, 1.1V
  else                 ADMUX = _BV(REFS0);                          // pin A0, 5V
  delay(20);                           // let the reference settle
  for (uint8_t i = 0; i < 10; i++) adcRead();
}

void loop() {
  if (g_source == 'W') {
    Serial.write(watchdogSample());
    Serial.flush();                    // no serial interrupt near the next one
  } else {
    Serial.write((uint8_t)adcRead());  // keep only the noisy low bits
  }
}
