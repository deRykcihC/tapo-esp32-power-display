# Tapo ESP32 Power Display

An ESP32 reads live watts from a Tapo P110 over local Wi-Fi and displays them on a two-color OLED. After one-time USB setup, the ESP32 can run from a wall charger. The display updates about every five seconds.

## Hardware

The standalone sketch was tested with a Tapo P110 (UK) using TPAP, an ESP32 Dev Module, and a 128×64 SSD1306 four-wire SPI OLED. It uses Arduino ESP32 core 4.0.0 and U8g2.

| OLED | ESP32 GPIO |
| --- | ---: |
| SCK | 18 |
| MOSI | 23 |
| CS | 27 |
| DC | 26 |
| RESET | 25 |

## Standalone setup

1. Open `TapoStandalone/TapoStandalone.ino` in Arduino IDE. Select **ESP32 Dev Module** and the board's USB port. Install U8g2 and upload the sketch.
2. Install the Python tools with Python 3.11 or newer. On Windows with the Python launcher, run `py -3 -m pip install -r requirements.txt`.
3. Close Arduino Serial Monitor, then run `py -3 setup_tapo_standalone.py --port COM11`. Substitute your board's port if it differs.
4. At the local prompts, enter the 2.4 GHz Wi-Fi name and password, the Tapo account password, and the plug's local IPv4 address. You can find the IP in the Tapo app's device information. After the first live reading, the ESP32 saves its Wi-Fi settings and Tapo sign-in credential in its flash for subsequent boots.
5. Press **BOOT** to flip the label and reading 180° within their respective color bands. **EN** restarts the ESP32.

Run the setup script again if the plug's IP address or your Wi-Fi details change. The standalone sketch uses the TPAP account-password mode tested with this P110.

## Optional USB bridge

The earlier `TapoPowerDisplay/TapoPowerDisplay.ino` sketch receives readings over USB. Upload that sketch and run `py -3 tapo_power_bridge.py --port COM11 --plug-ip <plug-ip>` with the same Python requirements. The bridge must stay open on the PC to send updates.

The Tapo client adaptation retains its upstream [MIT license](TapoStandalone/LICENSE-tapo.txt).
