/*
  Thertix - Station 1  v12
  keypad + PIR + LCD 16x2 I2C + red/green LEDs, and every event is reported
  to the Thertix / Sentinel platform over Wi-Fi.

  WIRING (unchanged from v10)
    Keypad R1..R4 -> 16, 17, 18, 19
    Keypad C1..C4 -> 21, 22, 23, 26
    LCD (I2C)     -> SDA 13, SCL 14, VCC 5V, GND GND, address 0x27
    PIR           -> OUT 34, VCC 5V, GND GND
    Red LED       -> 27, Green LED -> 32   (220-330 ohm)

  WHAT IT SENDS (one row per event on the platform)
    station online -> low
    motion         -> medium
    wrong code     -> medium
    access denied  -> high      (3 wrong codes, or 10 s with no code after motion)
    access granted -> low

  BEFORE UPLOADING, fill the CONFIG block below:
    1. WIFI_SSID / WIFI_PASS  - the network name and password (2.4 GHz only)
  This is the publishable copy: the project key and the device token are
  placeholders, so fill them too before flashing (see CONFIG below).

  The device token is not a database key: it can only report an event,
  classify one, heartbeat, set the platform mode and read the newest events.
  It cannot read or change anything else. To revoke it, set the
  station_tokens row to active = false in the database.

  Serial 115200 shows every step: Wi-Fi result, and the HTTP status of each post.
  If a post fails the station keeps working; only the report is lost.

  Code 4321, '*' clears, '#' submits.
  Libraries: LiquidCrystal_I2C. Wi-Fi and HTTP come with the ESP32 board package.
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <esp_system.h>

// ==================== CONFIG - EDIT THESE 2 LINES ==========================
const char* WIFI_SSID   = "PUT_WIFI_NAME_HERE";
const char* WIFI_PASS   = "PUT_WIFI_PASSWORD_HERE";

// FILL THESE TWO BEFORE FLASHING - they are placeholders on purpose in this copy.
//   SUPA_ANON     Supabase dashboard -> your project -> Project Settings -> API
//                 -> the "anon public" key. It is a public key, but leave it out
//                 of anything you publish so nobody can aim the board at another
//                 project.
//   STATION_TOKEN the station device token: the value of the station_tokens row
//                 in the database. Whoever reads a filled-in copy can post
//                 events and read the event list, so keep the filled copy on
//                 your machine and publish only this placeholder version.
const char* STATION_RPC = "https://dxvzkmrxzuouzadqppor.supabase.co/rest/v1/rpc/station_event";
const char* SUPA_ANON   = "PUT_SUPABASE_ANON_KEY_HERE";
const char* STATION_TOKEN = "PUT_STATION_TOKEN_HERE";
// ==========================================================================

const char* STATION_ID = "station-1";

// ----------------------------- pins ---------------------------------------
#define LCD_SDA 13
#define LCD_SCL 14
#define PIR_PIN 34
#define LED_RED 27
#define LED_GREEN 32

const byte ROWS = 4;
const byte COLS = 4;
char keys[ROWS][COLS] = {
  {'1','2','3','A'},
  {'4','5','6','B'},
  {'7','8','9','C'},
  {'*','0','#','D'}
};
byte rowPins[ROWS] = {16, 17, 18, 19};
byte colPins[COLS] = {21, 22, 23, 26};

LiquidCrystal_I2C lcd(0x27, 16, 2);

const String SECRET = "4321";
const unsigned long WARN_MS     = 10000;
const unsigned long GRANTED_MS  = 3000;
const byte MAX_WRONG = 3;

enum State { IDLE, GRANTED, WARNING, ALARM };
State state = IDLE;

String entry = "";
byte wrongCount = 0;
unsigned long warnStartedAt = 0;
unsigned long grantedAt = 0;
unsigned long lastBlink = 0;
bool redOn = false;
unsigned long lastPirCheck = 0;
bool lastPir = false;
long shownSeconds = -1;
unsigned long bootAt = 0;

WiFiClientSecure secureClient;

// --------------------------- platform -------------------------------------

// Sends one event to the platform. Never blocks the alarm logic for long and
// never changes what the station does locally.
void postEvent(const char* event, const char* severity, const char* category,
               const char* description, int value) {
  Serial.print("[POST] ");
  Serial.print(event);

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println(" -> skipped, no Wi-Fi");
    return;
  }
  if (strcmp(STATION_TOKEN, "PUT_STATION_TOKEN_HERE") == 0) {
    Serial.println(" -> skipped, STATION_TOKEN not set");
    return;
  }

  char body[560];
  snprintf(body, sizeof(body),
    "{\"p_token\":\"%s\",\"p_payload\":{\"source\":\"%s\",\"attack_category\":\"%s\",\"severity\":\"%s\","
    "\"description\":\"%s\",\"raw_payload\":{\"station\":\"%s\",\"event\":\"%s\",\"value\":%d}}}",
    STATION_TOKEN, STATION_ID, category, severity, description, STATION_ID, event, value);

  HTTPClient http;
  http.setTimeout(6000);
  http.setConnectTimeout(6000);
  if (!http.begin(secureClient, STATION_RPC)) {
    Serial.println(" -> begin failed");
    return;
  }
  http.addHeader("Content-Type", "application/json");
  http.addHeader("apikey", SUPA_ANON);
  http.addHeader("Authorization", String("Bearer ") + SUPA_ANON);

  int code = http.POST((uint8_t*)body, strlen(body));
  if (code > 0) {
    Serial.print(" -> HTTP ");
    Serial.println(code);
    if (code != 201) {
      String resp = http.getString();
      Serial.print("   platform said: ");
      Serial.println(resp.substring(0, 220));
    }
  } else {
    Serial.print(" -> connection failed: ");
    Serial.println(http.errorToString(code));
  }
  http.end();
}

void wifiConnect() {
  if (WiFi.status() == WL_CONNECTED) return;
  if (strcmp(WIFI_SSID, "PUT_WIFI_NAME_HERE") == 0) {
    Serial.println("Wi-Fi: name not set yet, skipping");
    return;
  }

  Serial.print("Wi-Fi: joining ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  unsigned long started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < 15000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("Wi-Fi OK, address ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("Wi-Fi failed. Station keeps working, it will retry.");
  }
}

// ------------------------------ screen ------------------------------------

void lcdShow(const char* l1, const char* l2) {
  lcd.clear();
  lcd.setCursor(0, 0); lcd.print(l1);
  lcd.setCursor(0, 1); lcd.print(l2);
}

void lcdLine2(const char* l2) {
  lcd.setCursor(0, 1); lcd.print("                ");
  lcd.setCursor(0, 1); lcd.print(l2);
}

// ------------------------------ keypad ------------------------------------

char scanKeypad() {
  for (byte r = 0; r < ROWS; r++) {
    for (byte i = 0; i < ROWS; i++) digitalWrite(rowPins[i], HIGH);
    digitalWrite(rowPins[r], LOW);
    delayMicroseconds(60);
    for (byte c = 0; c < COLS; c++) {
      if (digitalRead(colPins[c]) == LOW) {
        delay(25);
        if (digitalRead(colPins[c]) == LOW) {
          unsigned long t0 = millis();
          while (digitalRead(colPins[c]) == LOW && millis() - t0 < 400) delay(5);
          return keys[r][c];
        }
      }
    }
  }
  for (byte i = 0; i < ROWS; i++) digitalWrite(rowPins[i], HIGH);
  return 0;
}

// ------------------------------ states ------------------------------------

void enterState(byte s) {
  Serial.print("STATE -> "); Serial.println(s);
  state = (State)s;
  entry = "";
  shownSeconds = -1;
  digitalWrite(LED_RED, LOW);
  digitalWrite(LED_GREEN, LOW);
  redOn = false;

  switch (s) {
    case IDLE:
      digitalWrite(LED_GREEN, HIGH);
      lcdShow("THERTIX SECURE", "ENTER CODE");
      break;
    case GRANTED:
      digitalWrite(LED_GREEN, HIGH);
      grantedAt = millis();
      wrongCount = 0;
      lcdShow("ACCESS GRANTED", "WELCOME HOME");
      postEvent("access_granted", "low", "other",
                "Access granted at station 1 with the correct code", 0);
      break;
    case WARNING:
      lcdShow("MOTION DETECTED", "ENTER CODE 10s");
      postEvent("motion", "medium", "unauthorized_access",
                "Motion detected at station 1", 0);
      // start the 10 s countdown after the report, so the post never eats into it
      warnStartedAt = millis();
      break;
    case ALARM:
      lcdShow("ACCESS DENIED", "ENTER CODE");
      postEvent("access_denied", "high", "unauthorized_access",
                "Access denied at station 1 - alarm", (int)wrongCount);
      break;
  }
}

// ------------------------------ setup -------------------------------------

void setup() {
  Serial.begin(115200);
  delay(300);

  for (byte i = 0; i < ROWS; i++) { pinMode(rowPins[i], OUTPUT); digitalWrite(rowPins[i], HIGH); }
  for (byte c = 0; c < COLS; c++) pinMode(colPins[c], INPUT_PULLUP);

  pinMode(PIR_PIN, INPUT);
  pinMode(LED_RED, OUTPUT);
  pinMode(LED_GREEN, OUTPUT);
  digitalWrite(LED_RED, LOW);
  digitalWrite(LED_GREEN, LOW);

  Serial.println();
  Serial.print("reset reason = ");
  Serial.println((int)esp_reset_reason());
  Serial.println("BOOT OK - station1 v12");

  Wire.begin(LCD_SDA, LCD_SCL);
  lcd.init();
  lcd.backlight();
  lcdShow("THERTIX SECURE", "CONNECTING...");

  secureClient.setInsecure();   // TLS without a certificate bundle
  wifiConnect();

  enterState(IDLE);
  bootAt = millis();

  postEvent("station_online", "low", "other", "Station 1 is online", 0);
}

// ------------------------------- loop -------------------------------------

void loop() {
  unsigned long now = millis();

  // keep the Wi-Fi link alive in the background
  static unsigned long lastWifiTry = 0;
  if (WiFi.status() != WL_CONNECTED && now - lastWifiTry > 30000) {
    lastWifiTry = now;
    wifiConnect();
  }

  // PIR
  if (now - lastPirCheck > 200) {
    lastPirCheck = now;
    bool pir = digitalRead(PIR_PIN);
    if (pir && !lastPir && state == IDLE && millis() - bootAt > 30000) enterState(WARNING);
    lastPir = pir;
  }

  // countdown while waiting for the code
  if (state == WARNING) {
    long left = (long)WARN_MS - (long)(now - warnStartedAt);
    if (left <= 0) {
      enterState(ALARM);
    } else {
      long secs = (left + 999) / 1000;
      if (secs != shownSeconds) {
        shownSeconds = secs;
        char line2[17];
        snprintf(line2, sizeof(line2), "ENTER CODE %2lds", secs);
        lcdLine2(line2);
      }
      if (now - lastBlink > 500) { lastBlink = now; redOn = !redOn; digitalWrite(LED_RED, redOn); }
    }
  }

  if (state == ALARM && now - lastBlink > 150) {
    lastBlink = now; redOn = !redOn; digitalWrite(LED_RED, redOn);
  }

  if (state == GRANTED && now - grantedAt > GRANTED_MS) enterState(IDLE);

  // keypad
  char k = scanKeypad();
  if (!k) return;
  Serial.print("KEY: "); Serial.println(k);

  if (k == '*') {
    entry = "";
    if (state != GRANTED) lcdLine2("ENTER CODE");
    return;
  }

  if (k == '#') {
    if (entry == SECRET) {
      enterState(GRANTED);
    } else {
      wrongCount++;
      entry = "";
      if (wrongCount >= MAX_WRONG) {
        enterState(ALARM);
      } else {
        lcdLine2("WRONG CODE");
        char why[64];
        snprintf(why, sizeof(why), "Wrong code at station 1 (%d of %d)", (int)wrongCount, (int)MAX_WRONG);
        postEvent("wrong_code", "medium", "unauthorized_access", why, (int)wrongCount);
        delay(1200);
        if (state == WARNING) shownSeconds = -1;
        else lcdLine2("ENTER CODE");
      }
    }
    return;
  }

  if (state != GRANTED) {
    if (entry.length() < 8) entry += k;
    char stars[9];
    byte n = entry.length();
    for (byte i = 0; i < n; i++) stars[i] = '*';
    stars[n] = '\0';
    lcdLine2(stars);
  }
}
