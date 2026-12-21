#include <Preferences.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include <cJSON.h>
#include <mbedtls/platform_util.h>

#include "Tpap.h"

SET_LOOP_TASK_STACK_SIZE(16 * 1024);

U8G2_SSD1306_128X64_NONAME_F_4W_SW_SPI oled(U8G2_R0, 18, 23, 27, 26, 25);
TpapMeter meter;

struct Settings {
  char ssid[33] = {};
  char wifiPassword[65] = {};
  char tapoCredential[41] = {};
  char plugAddress[16] = {};
};

bool saveSettings(const Settings& settings);
bool connectWiFi(const Settings& settings);
const char* connectMeter(const Settings& settings);

Settings active;
char usbInput[768];
size_t inputLength = 0;
bool discardLine = false;
bool cryptoReady = false;
bool canReconnect = true;
unsigned long nextAttempt = 0;
constexpr unsigned long pollEvery = 5000;
constexpr unsigned long reconnectDelay = 60000;
constexpr int displayWidth = 128;
constexpr int displayHeight = 64;
constexpr int yellowHeight = 16;
constexpr int bootPin = 0;
constexpr unsigned long debounceUs = 80000;
bool upsideDown = false;
const char* displayLabel = "Starting...";
int displayWatts = -1;
portMUX_TYPE buttonLock = portMUX_INITIALIZER_UNLOCKED;
volatile unsigned long lastButtonEdge = 0;
volatile bool rotateRequested = false;

void drawCentered(const char* text, int top, int bottom) {
  int ascent = oled.getAscent();
  int textHeight = ascent - oled.getDescent();
  int baseline = top + (bottom - top - textHeight) / 2 + ascent;
  oled.setClipWindow(0, top, displayWidth, bottom);
  oled.drawStr((displayWidth - oled.getStrWidth(text)) / 2, baseline, text);
}

void redrawDisplay() {
  // R2 reverses the logical row order, so move each line to the rows
  // that map back to its original physical color band.
  oled.setDisplayRotation(upsideDown ? U8G2_R2 : U8G2_R0);
  oled.setMaxClipWindow();
  oled.clearBuffer();
  int yellowTop = upsideDown ? displayHeight - yellowHeight : 0;
  int blueTop = upsideDown ? 0 : yellowHeight;
  int blueBottom = blueTop + displayHeight - yellowHeight;

  oled.setFont(u8g2_font_helvB10_tr);
  drawCentered("Plug Power", yellowTop, yellowTop + yellowHeight);
  if (displayWatts >= 0) {
    char reading[16];
    snprintf(reading, sizeof(reading), "%d W", displayWatts);
    oled.setFont(u8g2_font_helvB24_tr);
    if (oled.getStrWidth(reading) > displayWidth - 4) oled.setFont(u8g2_font_helvB18_tr);
    drawCentered(reading, blueTop, blueBottom);
  } else {
    oled.setFont(u8g2_font_6x12_tr);
    if (oled.getStrWidth(displayLabel) > displayWidth - 4) oled.setFont(u8g2_font_5x8_tr);
    drawCentered(displayLabel, blueTop, blueBottom);
  }
  oled.setMaxClipWindow();
  oled.sendBuffer();
}

void show(const char* label, int watts = -1) {
  displayLabel = label;
  displayWatts = watts;
  redrawDisplay();
}

void ARDUINO_ISR_ATTR onBootPress() {
  unsigned long now = micros();
  portENTER_CRITICAL_ISR(&buttonLock);
  if (now - lastButtonEdge >= debounceUs) rotateRequested = true;
  lastButtonEdge = now;
  portEXIT_CRITICAL_ISR(&buttonLock);
}

void handleDisplayButton() {
  portENTER_CRITICAL(&buttonLock);
  bool rotate = rotateRequested;
  rotateRequested = false;
  portEXIT_CRITICAL(&buttonLock);
  if (!rotate) return;

  upsideDown = !upsideDown;
  redrawDisplay();
  Preferences preferences;
  if (preferences.begin("tapo-display", false)) preferences.putBool("flipped", upsideDown);
  Serial.printf("DISPLAY %d\n", upsideDown ? 180 : 0);
}

bool saveSettings(const Settings& settings) {
  Preferences preferences;
  if (!preferences.begin("tapo-display", false)) return false;
  return preferences.putBytes("config", &settings, sizeof(settings)) == sizeof(settings);
}

void loadSettings() {
  Preferences preferences;
  if (!preferences.begin("tapo-display", true)) return;
  if (preferences.getBytesLength("config") == sizeof(active)) {
    preferences.getBytes("config", &active, sizeof(active));
  }
  active.ssid[sizeof(active.ssid) - 1] = '\0';
  active.wifiPassword[sizeof(active.wifiPassword) - 1] = '\0';
  active.tapoCredential[sizeof(active.tapoCredential) - 1] = '\0';
  active.plugAddress[sizeof(active.plugAddress) - 1] = '\0';
}

bool connectWiFi(const Settings& settings) {
  show("Connecting Wi-Fi");
  WiFi.disconnect();
  WiFi.begin(settings.ssid, settings.wifiPassword);
  unsigned long started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < 20000) {
    handleDisplayButton();
    delay(40);
  }
  return WiFi.status() == WL_CONNECTED;
}

const char* connectMeter(const Settings& settings) {
  IPAddress address;
  if (!address.fromString(settings.plugAddress)) return "Invalid plug IP";
  if (WiFi.status() != WL_CONNECTED && !connectWiFi(settings)) return "Wi-Fi failed";
  show("Signing in to Tapo");
  return meter.connect(address, settings.tapoCredential);
}

bool readSetting(cJSON* json, const char* key, char* output, size_t capacity, bool allowEmpty = false) {
  const char* value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, key));
  if (!value) return false;
  size_t length = strlen(value);
  if ((!allowEmpty && !length) || length >= capacity) return false;
  memcpy(output, value, length + 1);
  // The parsed settings remain in RAM only until setup finishes.
  mbedtls_platform_zeroize(const_cast<char*>(value), length);
  return true;
}

void provision(char* input) {
  if (!cryptoReady) {
    Serial.println("ERROR: Cryptography self-test failed.");
    return;
  }
  Settings candidate;
  cJSON* json = cJSON_Parse(input);
  bool valid = readSetting(json, "ssid", candidate.ssid, sizeof(candidate.ssid))
      && readSetting(json, "wifi", candidate.wifiPassword, sizeof(candidate.wifiPassword), true)
      && readSetting(json, "tapo", candidate.tapoCredential, sizeof(candidate.tapoCredential))
      && readSetting(json, "ip", candidate.plugAddress, sizeof(candidate.plugAddress))
      && strlen(candidate.tapoCredential) == 40
      && strspn(candidate.tapoCredential, "0123456789abcdef") == 40;
  cJSON_Delete(json);
  if (!valid) {
    Serial.println("ERROR: Invalid settings.");
    mbedtls_platform_zeroize(&candidate, sizeof(candidate));
    return;
  }

  meter.close();
  WiFi.disconnect();
  const char* error = connectMeter(candidate);
  int watts = 0;
  if (!error) error = meter.readWatts(watts);
  if (!error && !saveSettings(candidate)) error = "Could not save settings";

  if (error) {
    show(error);
    Serial.printf("ERROR: %s\n", error);
    meter.close();
    WiFi.disconnect();
    // Wait for the owner to retry instead of repeatedly testing a wrong credential.
    canReconnect = false;
  } else {
    active = candidate;
    canReconnect = true;
    show(nullptr, watts);
    Serial.printf("LIVE %d W (settings saved on the ESP32)\n", watts);
    nextAttempt = millis() + pollEvery;
  }
  mbedtls_platform_zeroize(&candidate, sizeof(candidate));
}

void handleUsb() {
  while (Serial.available()) {
    char character = Serial.read();
    if (character == '\r') continue;
    if (character == '\n') {
      usbInput[inputLength] = '\0';
      if (!discardLine && strcmp(usbInput, "STATUS") == 0) {
        Serial.println(cryptoReady ? "TAPO_STANDALONE_READY" : "ERROR: Cryptography self-test failed.");
      } else if (!discardLine && usbInput[0] == '{') {
        provision(usbInput);
      }
      mbedtls_platform_zeroize(usbInput, inputLength);
      inputLength = 0;
      discardLine = false;
    } else if (inputLength < sizeof(usbInput) - 1) {
      usbInput[inputLength++] = character;
    } else {
      discardLine = true;
    }
  }
}

void setup() {
  Serial.begin(115200);
  oled.begin();
  Preferences preferences;
  if (preferences.begin("tapo-display", true)) {
    upsideDown = preferences.getBool("flipped", false);
    preferences.end();
  }
  pinMode(bootPin, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(bootPin), onBootPress, FALLING);
  show("Starting...");
  Serial.printf("DISPLAY %d\n", upsideDown ? 180 : 0);
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  cryptoReady = TpapMeter::selfTest();
  Serial.println(cryptoReady ? "TPAP self-test OK" : "ERROR: Cryptography self-test failed.");
  if (!cryptoReady) {
    show("TPAP self-test failed");
    return;
  }
  loadSettings();
  if (!active.ssid[0]) show("USB setup required");
}

void loop() {
  handleDisplayButton();
  handleUsb();
  if (!cryptoReady || !active.ssid[0] || !canReconnect || static_cast<int32_t>(millis() - nextAttempt) < 0) {
    delay(20);
    return;
  }

  if (WiFi.status() != WL_CONNECTED) meter.close();
  const char* error = nullptr;
  if (!meter.connected()) error = connectMeter(active);
  int watts = 0;
  if (!error) error = meter.readWatts(watts);
  if (error) {
    show(error);
    Serial.printf("ERROR: %s\n", error);
    meter.close();
    if (strcmp(error, "Tapo password refused") == 0 || strcmp(error, "P110 sign-in refused") == 0
        || strcmp(error, "P110 proof invalid") == 0) canReconnect = false;
    nextAttempt = millis() + reconnectDelay;
  } else {
    show(nullptr, watts);
    Serial.printf("LIVE %d W\n", watts);
    nextAttempt = millis() + pollEvery;
  }
}
