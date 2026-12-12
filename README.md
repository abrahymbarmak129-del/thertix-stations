# Thertix / Sentinel stations (ESP32)

Firmware for the two boards of the project. Each sketch is a single `.ino`
file: open it in the Arduino IDE, pick the board, upload.

---

## station2_v14_usb.ino — Station 2, the alarm board (USB only)

**What it is.** The board that shows what the platform is doing. Two OLED
screens (a bar graph of events per minute, and a threat gauge), a 16x2 LCD with
the plain-language verdict, three LEDs, a buzzer, and three buttons. It has
three modes: **normal**, **off** (maintenance) and **emergency**.

**Board.** ESP32 DevKit (ESP32-WROOM-32, 4 MB flash). Tested on a DevKit V1
style board. It needs an ESP32 with two I2C buses available (`Wire` and
`Wire1`), which every ESP32 DevKit has.

**Libraries** (Arduino IDE → Tools → Manage Libraries):
- **Adafruit SSD1306** — installs Adafruit GFX Library and Adafruit BusIO with it
- **esp32** board package by Espressif (Boards Manager)

There is no LiquidCrystal_I2C in this sketch: the 16x2 LCD is driven directly,
because its backpack sits on the same bus as OLED 2.

**No Wi-Fi.** The board never touches the network. It prints one JSON object
per line on the USB serial port at 115200 baud and reads status lines back. The
full protocol is written at the top of the sketch. A small bridge program on
the laptop is what reaches the platform; without it the board still works and
shows `USB MODE / WAITING FOR PC`.

**Wiring**

| Part | Pins |
| --- | --- |
| OLED 1 (graph) | SDA 21, SCL 22 |
| OLED 2 (gauge) | SDA 32, SCL 33 |
| LCD 16x2 (I2C, 0x27) | SDA 32, SCL 33 (shares OLED 2) |
| Buzzer (through 100 Ω) | 27 |
| Green / yellow / red LED | 18 / 19 / 23 |
| Buttons NORMAL / OFF / EMERGENCY | 5 / 4 / 2, each to GND, `INPUT_PULLUP` |

---

## station1_v12.ino — Station 1, the vault (keypad + motion)

**What it is.** The door board: a 4x4 keypad, a PIR motion sensor, a 16x2 LCD
and a red and a green LED. It reports every event to the platform over Wi-Fi:
station online, motion, wrong code, access denied, access granted.

**Board.** ESP32 DevKit, on a **2.4 GHz** Wi-Fi network (the ESP32 cannot see
5 GHz).

**Libraries.** LiquidCrystal_I2C. Wi-Fi and HTTP come with the esp32 board
package.

**Config.** Before flashing, fill `WIFI_SSID`, `WIFI_PASS`, `SUPA_ANON` and
`STATION_TOKEN` in the CONFIG block. This published copy has placeholders on
purpose. The filled-in copy stays off GitHub: the device token can post events
and read the newest ones, so it does not belong in a public repo.

**Code** 4321, `*` clears, `#` submits.

**Wiring**

| Part | Pins |
| --- | --- |
| Keypad rows R1..R4 | 16, 17, 18, 19 |
| Keypad columns C1..C4 | 21, 22, 23, 26 |
| LCD 16x2 (I2C, 0x27) | SDA 13, SCL 14 |
| PIR OUT | 34 |
| Red / green LED | 27 / 32 |

---

## Which is which

- **Station 1** is the vault: keypad, motion, one LCD, two LEDs. Wi-Fi.
- **Station 2** is the alarm and monitoring board: two OLEDs, a third screen,
  buzzer, three LEDs, three buttons. USB only.

They are two separate boards running two separate sketches. Nothing is shared
between them at the code level.
