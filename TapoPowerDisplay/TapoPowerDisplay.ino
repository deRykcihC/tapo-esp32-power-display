#include <U8g2lib.h>
#include <math.h>
#include <stdlib.h>

// Pin order: SCK, MOSI, CS, DC, RESET. Matches the existing OledDance sketch.
U8G2_SSD1306_128X64_NONAME_F_4W_SW_SPI oled(U8G2_R0, 18, 23, 27, 26, 25);

constexpr unsigned long readingTimeoutMs = 20000;
char input[24];
size_t inputLength = 0;
bool discardLine = false;
bool hasReading = false;
unsigned long lastReadingAt = 0;

void drawWaiting() {
  oled.clearBuffer();
  oled.setFont(u8g2_font_helvB12_tr);
  oled.drawStr(0, 20, "PC power");
  oled.setFont(u8g2_font_6x12_tr);
  oled.drawStr(0, 43, "Waiting for Tapo...");
  oled.sendBuffer();
}

void showReading(float watts) {
  char label[24];
  snprintf(label, sizeof(label), "%.1f W", watts);
  oled.clearBuffer();
  oled.setFont(u8g2_font_helvB12_tr);
  oled.drawStr(0, 17, "PC power");
  oled.setFont(u8g2_font_helvB24_tr);
  int width = oled.getStrWidth(label);
  if (width > oled.getDisplayWidth()) {
    oled.setFont(u8g2_font_helvB18_tr);
    width = oled.getStrWidth(label);
  }
  oled.drawStr((oled.getDisplayWidth() - width) / 2, 53, label);
  oled.sendBuffer();
  Serial.print("OK ");
  Serial.println(watts, 1);
}

void setup() {
  Serial.begin(115200);
  oled.begin();
  drawWaiting();
}

void loop() {
  while (Serial.available() > 0) {
    char character = Serial.read();
    if (character == '\n') {
      input[inputLength] = '\0';
      char* end;
      float watts = strtof(input, &end);
      if (!discardLine && end != input && *end == '\0' && isfinite(watts) && watts >= 0 && watts <= 10000) {
        lastReadingAt = millis();
        hasReading = true;
        showReading(watts);
      }
      inputLength = 0;
      discardLine = false;
    } else if (character != '\r') {
      if (inputLength < sizeof(input) - 1) {
        input[inputLength++] = character;
      } else {
        discardLine = true;
      }
    }
  }

  if (hasReading && millis() - lastReadingAt >= readingTimeoutMs) {
    hasReading = false;
    drawWaiting();
  }
}
