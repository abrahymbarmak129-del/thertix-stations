/*
  Thertix - Station 2  v6 (USB mode, LCD on 32/33)
  v5: the LCD sits on the same bus as OLED 2 (32/33) and is driven
  directly, no LiquidCrystal library.
  v6: NORMAL now dismisses the event on the LCD. Before, the next 3 s
  status poll put the same open event straight back, so the red LED
  and the buzzer returned until the cable was pulled.
  Same board, same displays, same buttons, but no Wi-Fi at all: the board
  talks to the laptop over the USB cable and the laptop talks to the platform.

  WHY: the hotspot would not let the ESP32 associate. USB needs no network on
  the board, so the board boots and works with zero Wi-Fi.

  WIRING (unchanged from v3)
    OLED 1   SDA 21, SCL 22   (events per minute, last 12 minutes)
    OLED 2   SDA 32, SCL 33   (threat gauge)
    LCD 16x2 SDA 32, SCL 33, address 0x27 (shared with OLED 2)
    Buzzer 27, green 18, yellow 19, red 23
    Buttons NORMAL 5, OFF 4, EMERGENCY 2 (to GND, INPUT_PULLUP)

  WHAT RUNS WHERE
    Board  : buttons, LEDs, buzzer, LCD and both OLEDs. It never touches the
             network; it only prints and reads JSON lines on Serial 115200.
    Laptop : bridge.ps1 opens the COM port, forwards the board's events to the
             platform and sends the platform status back, so the LCD and the
             LEDs still show NO ATTACK / VERIFYING / MITIGATING / ATTACK
             MITIGATED, and the dashboard banner still follows the buttons.

  SERIAL PROTOCOL - one JSON object per line, 115200 baud, "\n" at the end
    board -> laptop
      {"t":"hello","fw":"station2-v4-usb","station":"station-2"}
      {"t":"event","p":{...}}          report an attack / emergency
      {"t":"mode","p":{"mode":"hunting|maintenance|normal",...}}
      {"t":"hb","p":{"status":"online|maintenance"}}
    laptop -> board
      {"t":"status","level":"none|verify|mitigating|mitigated|breach",
       "cat":"UNAUTH ACCESS","ai":true,"mode":"normal","age":42}
      {"t":"graph","bins":[0,0,1,0,...]}    12 numbers, oldest first
      {"t":"ack","ok":true}                 ignored, keeps the log readable
    Anything that is not a JSON line is ignored by both sides, and a line
    longer than 400 characters is dropped, so a half line can never wedge it.

  THE LCD
    USB MODE / WAITING FOR PC     no bridge yet, or the bridge stopped
    NO ATTACK / ALL CLEAR         platform says nothing is open
    AI:UNAUTH ACCESS / VERIFYING  an attack is in, the platform has not answered
    ... / MITIGATING              an automated response is queued
    ATTACK MITIGATED / <type>     resolved, or a response was executed
    BREACH DETECTED / NOT MITIGATED  still open after 90 s
    PLATFORM OFF / PRESS NORMAL   OFF was pressed here
  "AI:" means the platform attached a classification to the event, "EV:" means
  it did not yet. The bridge does that classification right after the event,
  so "AI:" normally appears within one status update.

  BUTTONS (identical to v3)
    NORMAL (5)     back to normal: heartbeat online, platform mode back to what
                   it was before OFF, and the board follows the platform again.
    OFF (4)        maintenance: the dashboard shows the maintenance banner, the
                   station shows maintenance, and the board goes quiet until
                   NORMAL.
    EMERGENCY (2)  sends a simulated physical attack, sets the platform mode to
                   hunting, and switches the board back on. Works while OFF.

  Libraries: Adafruit SSD1306 + Adafruit GFX. The LCD needs none:
             it is driven directly on the 32/33 bus.
  Board: ESP32 Dev Module. Nothing else to install.
*/

#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

// ============================== CONFIG ====================================
// Nothing to fill in. No Wi-Fi, no key, no token: the laptop holds the token.
const char* STATION_ID = "station-2";
const char* FW_VERSION = "station2-v14-usb";
// ==========================================================================

// ------------------------------- pins -------------------------------------
#define OLED1_SDA   21
#define OLED1_SCL   22
#define OLED2_SDA   32
#define OLED2_SCL   33
#define LCD_ADDR    0x27
#define LCD_SDA     32          // same bus as OLED 2
#define LCD_SCL     33
#define BUZZER_PIN  27
#define LED_GREEN   18
#define LED_YELLOW  19
#define LED_RED     23
#define BTN_NORMAL   5
#define BTN_OFF      4
#define BTN_EMERG    2         // kept on his wiring; see the sniffer below

// ------------------------------ timing ------------------------------------
const unsigned long HEARTBEAT_MS      = 60000;
const unsigned long SCREEN_MS         = 1000;
const unsigned long LINK_TIMEOUT_MS   = 12000;   // no status line for this long = no PC
const unsigned long HELLO_MS          = 5000;    // re-announce until the PC answers
const size_t        MAX_LINE          = 400;

Adafruit_SSD1306 oled1(128, 64, &Wire, -1);
Adafruit_SSD1306 oled2(128, 64, &Wire1, -1);

// Which displays answered on the bus. The graph goes on the first one found,
// the gauge on the second, so the board still works with a single OLED.
Adafruit_SSD1306* graphDev = nullptr;
Adafruit_SSD1306* gaugeDev = nullptr;

enum Level { LV_NONE, LV_VERIFY, LV_MITIGATING, LV_MITIGATED, LV_BREACH };
Level level = LV_NONE;

bool     platformOff = false;
String   activeMode = "normal";   // normal or hunting; what NORMAL restores
String   category = "";
bool     categoryFromAI = false;
String   lcd1 = "", lcd2 = "";
uint16_t minuteCounts[12];
// One point per minute for the last 12 minutes: how much threat was open at
// that minute. 0 clear, 1 verifying, 2 mitigating, 3 breach/not mitigated.
uint8_t  threatHist[12] = {0};
unsigned long lastMinuteRoll = 0;

// The OLED trace works like a heart monitor: a flat baseline, and one sharp
// beat for every attack. While an attack is still open the beats keep coming,
// so the "heart rate" on screen is the attack activity. Mitigated = it settles.
#define TRACE_N 64
int8_t   trace[TRACE_N] = {0};
unsigned long lastTraceShift = 0;
unsigned long lastBeatAt = 0;
uint8_t  beatPhase = 255;               // 255 = between beats
const int8_t QRS[5] = {0, 5, 30, -9, 2};
unsigned long levelSince = 0;
unsigned long lastBlink = 0, lastScreen = 0, lastBuzz = 0, lastHeartbeat = 0;
unsigned long lastStatusAt = 0, lastHello = 0;
bool     blinkOn = false, buzzOn = false, linkOk = false;
bool     localEmergency = false;   // EMERGENCY pressed here, not a platform breach
bool     clockOk = true;   // the bridge sends ready-made bins, no clock needed

// NORMAL dismisses whatever the LCD is showing. Without this the next status
// poll re-applied the same open event and the red LED came straight back.
bool     ackOn = false;
String   ackId = "", ackDet = "";   // what was dismissed, when the bridge sends it
long     ackAge = -1;               // age of the dismissed event, in seconds
String   stId = "", stDet = "";     // what the last shown status carried
long     stAge = -1;

void setLevel(Level l, const String& label, bool fromAI);
void sniffSetup();
bool emergencyPressed();
void updateOutputs();
void sendLine(const String& s);

// =========================== small helpers ================================

String cut16(const String& s) { return s.length() > 16 ? s.substring(0, 16) : s; }

// ---------------------------- LCD 16x2, no library ------------------------
// The backpack on this board answers at 0x27 on the 32/33 bus, the same bus
// OLED 2 uses, so both share Wire1. P0=RS  P1=RW  P2=EN  P3=backlight
// P4..P7=D4..D7.
static TwoWire *lcdBus = &Wire1;

static void lcdExp(uint8_t d) {
  lcdBus->beginTransmission(LCD_ADDR);
  lcdBus->write(d);
  lcdBus->endTransmission();
}

static void lcdPulse(uint8_t d) {
  lcdExp((uint8_t)(d | 0x04));  delayMicroseconds(60);
  lcdExp((uint8_t)(d & ~0x04)); delayMicroseconds(60);
}

static void lcdNib(uint8_t n, bool rs) {
  lcdPulse((uint8_t)((n << 4) | 0x08 | (rs ? 0x01 : 0x00)));
}

static void lcdByte(uint8_t v, bool rs) {
  lcdNib((uint8_t)((v >> 4) & 0x0F), rs);
  lcdNib((uint8_t)(v & 0x0F), rs);
}

static void lcdCmd(uint8_t c) { lcdByte(c, false); }

static void lcdPut(const String& s) {
  for (unsigned int i = 0; i < s.length(); i++) lcdByte((uint8_t)s[i], true);
}

// Called once, after the OLEDs are up: the bus clock is already set.
void lcdInit() {
  delay(60);
  lcdExp(0x08);                  // backlight on, data low
  delay(20);
  lcdNib(0x03, false); delay(6);
  lcdNib(0x03, false); delay(6);
  lcdNib(0x03, false); delay(2);
  lcdNib(0x02, false); delay(2); // 4-bit mode
  lcdCmd(0x28); delay(2);        // 4-bit, 2 lines, 5x8
  lcdCmd(0x0C); delay(2);        // display on, cursor off
  lcdCmd(0x06); delay(2);        // entry mode left to right
  lcdCmd(0x01); delay(4);        // clear
}


// first "key":"value" at or after index from
bool jsonStr(const String& s, const char* key, int from, String& out) {
  String pat = String("\"") + key + "\":\"";
  int i = s.indexOf(pat, from < 0 ? 0 : from);
  if (i < 0) return false;
  int start = i + pat.length();
  int end = s.indexOf('"', start);
  if (end < 0) return false;
  out = s.substring(start, end);
  return true;
}

// number value for a key, or def when it is missing
long jsonNum(const String& s, const char* key, long def) {
  String pat = String("\"") + key + "\":";
  int i = s.indexOf(pat);
  if (i < 0) return def;
  int p = i + pat.length();
  while (p < (int)s.length() && (s[p] == ' ' || s[p] == '\"')) p++;
  bool neg = false;
  if (p < (int)s.length() && s[p] == '-') { neg = true; p++; }
  long v = 0;
  bool any = false;
  while (p < (int)s.length() && s[p] >= '0' && s[p] <= '9') { v = v * 10 + (s[p] - '0'); p++; any = true; }
  if (!any) return def;
  return neg ? -v : v;
}

// is there a non-empty array of objects right after this key?
bool hasRow(const String& s, int keyIdx) {
  if (keyIdx < 0) return false;
  int b = s.indexOf('[', keyIdx);
  if (b < 0) return false;
  int p = b + 1;
  while (p < (int)s.length() && (s[p] == ' ' || s[p] == '\n' || s[p] == '\r')) p++;
  return p < (int)s.length() && s[p] == '{';
}

String shortCategory(const String& c) {
  if (c == "brute_force")         return "BRUTE FORCE";
  if (c == "sql_injection")       return "SQL INJECTION";
  if (c == "ddos")                return "DDOS";
  if (c == "port_scanning")       return "PORT SCAN";
  if (c == "suspicious_login")    return "SUSP LOGIN";
  if (c == "unauthorized_access") return "UNAUTH ACCESS";
  if (c == "other")               return "UNKNOWN";
  return c.length() ? c : "UNKNOWN";
}

// ============================== state =====================================

void setLevel(Level l, const String& label, bool fromAI) {
  {
    uint8_t rank = 0;
    switch (l) {
      case LV_VERIFY:     rank = 1; break;
      case LV_MITIGATING: rank = 2; break;
      case LV_BREACH:     rank = 3; break;
      default:            rank = 0; break;   // none or mitigated: nothing open
    }
    if (rank > threatHist[11]) threatHist[11] = rank;
  }
  if (l != level || label != category || fromAI != categoryFromAI) {
    Serial.print("# STATE -> "); Serial.println((int)l);
    level = l;
    category = label;
    categoryFromAI = fromAI;
    levelSince = millis();
  }
}

// ============================== serial link ===============================
// The only way out of the board. One JSON object per line, no network.

void sendLine(const String& s) { Serial.println(s); }

String hbLine(const char* status) {
  return String("{\"t\":\"hb\",\"p\":{\"status\":\"") + status + "\"}}";
}

String modeLine(const char* mode, const char* prev, const char* reason) {
  return String("{\"t\":\"mode\",\"p\":{\"mode\":\"") + mode +
         "\",\"prev_mode\":\"" + prev + "\",\"reason\":\"" + reason +
         "\",\"station\":\"" + STATION_ID + "\"}}";
}

String eventLine() {
  return String("{\"t\":\"event\",\"p\":{\"source\":\"station-2-emergency\","
                "\"attack_category\":\"unauthorized_access\",\"severity\":\"high\","
                "\"description\":\"Emergency button pressed at station 2 - simulated physical intrusion\","
                "\"raw_payload\":{\"station\":\"") + STATION_ID +
         "\",\"event\":\"emergency_button\"}}}";
}

void sendHello() {
  sendLine(String("{\"t\":\"hello\",\"fw\":\"") + FW_VERSION + "\",\"station\":\"" + STATION_ID + "\"}");
  lastHello = millis();
}

void heartbeat(const char* status) {
  sendLine(hbLine(status));
  lastHeartbeat = millis();
}

void postMode(const char* mode, const char* prev, const char* reason) {
  sendLine(modeLine(mode, prev, reason));
}

// Level names come from the bridge, which computes them from the platform.
Level levelFromName(const String& s) {
  if (s == "verify")     return LV_VERIFY;
  if (s == "mitigating") return LV_MITIGATING;
  if (s == "mitigated")  return LV_MITIGATED;
  if (s == "breach")     return LV_BREACH;
  return LV_NONE;
}

// Is this status still about the event NORMAL dismissed?
bool sameEvent(const String& id, const String& det, long age) {
  if (ackId.length() && id.length())   return id == ackId;
  if (ackDet.length() && det.length()) return det == ackDet;
  if (age < 0) return true;                        // nothing to compare with
  if (ackAge < 0) { ackAge = age; return true; }   // learn the baseline once
  if (age >= ackAge) return true;                  // the same event only ages
  return (ackAge - age) <= 5;                      // clock jitter, still the same
}

// NORMAL: dismiss what is on the LCD right now.
void acknowledgeEvent() {
  ackOn = true;
  ackId = stId;
  ackDet = stDet;
  ackAge = stAge;
  setLevel(LV_NONE, "", false);
  if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
  lcd1 = ""; lcd2 = "";              // force a redraw
}

// {"t":"status","level":"...","cat":"...","ai":true,"mode":"...","age":12}
// "id" and "det" are optional: when the bridge sends them the dismissal is
// exact, and when it does not the age tells one event from the next.
void handleStatus(const String& line) {
  String lv, cat, mode, id, det;
  if (!jsonStr(line, "level", 0, lv)) return;
  jsonStr(line, "cat", 0, cat);
  jsonStr(line, "mode", 0, mode);
  jsonStr(line, "id", 0, id);
  jsonStr(line, "det", 0, det);
  long age = jsonNum(line, "age", -1);
  bool fromAI = (line.indexOf("\"ai\":true") >= 0);

  lastStatusAt = millis();
  linkOk = true;

  Level want = levelFromName(lv);
  if (want == LV_NONE) {
    // Right after EMERGENCY the first poll can land before the bridge has
    // posted the event. Keep EMERGENCY / CHECKING... up instead of flashing
    // ALL CLEAR, then accept the clear answer once a few seconds have passed.
    if (localEmergency && millis() - levelSince < 6000) return;
    localEmergency = false;
    ackOn = false; setLevel(LV_NONE, "", false); return;
  }
  localEmergency = false;            // the platform has spoken, show its verdict

  // Already dismissed: keep it off the LCD and the buzzer quiet.
  if (ackOn && sameEvent(id, det, age)) { setLevel(LV_NONE, "", false); return; }

  ackOn = false;                     // a different event: show it again
  stId = id; stDet = det; stAge = age;
  setLevel(want, shortCategory(cat), fromAI && cat.length() > 0);
}

// {"t":"graph","bins":[12 numbers, oldest first]}
void handleGraph(const String& line) {
  int i = line.indexOf("\"bins\"");
  if (i < 0) return;
  int b = line.indexOf('[', i);
  int e = line.indexOf(']', b < 0 ? 0 : b);
  if (b < 0 || e < 0 || e < b) return;
  for (uint8_t k = 0; k < 12; k++) minuteCounts[k] = 0;
  uint8_t slot = 0;
  int p = b + 1;
  while (p < e && slot < 12) {
    while (p < e && (line[p] == ' ' || line[p] == ',')) p++;
    int val = 0;
    bool any = false;
    while (p < e && line[p] >= '0' && line[p] <= '9') { val = val * 10 + (line[p] - '0'); p++; any = true; }
    if (!any) break;
    minuteCounts[slot++] = (uint16_t)val;
  }
  lastStatusAt = millis();
  linkOk = true;
}

void handleLine(String line) {
  line.trim();
  if (line.length() == 0 || line.length() > MAX_LINE) return;
  if (line[0] != '{') return;                 // debug text, ignore
  String t;
  if (!jsonStr(line, "t", 0, t)) return;
  if (t == "status")      handleStatus(line);
  else if (t == "graph")  handleGraph(line);
  // "ack" and anything else: nothing to do
}

String rxBuf;

void readSerial() {
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\n') {
      handleLine(rxBuf);
      rxBuf = "";
    } else if (c != '\r') {
      if (rxBuf.length() < MAX_LINE + 1) rxBuf += c;
      else rxBuf = "";                        // overlong line: drop it whole
    }
  }
}

// The board keeps working with no PC attached: it just says so.
void checkLink() {
  bool wasOk = linkOk;
  linkOk = (lastStatusAt != 0) && (millis() - lastStatusAt < LINK_TIMEOUT_MS);
  if (wasOk && !linkOk) {
    Serial.println("# bridge stopped answering, USB MODE");
    setLevel(LV_NONE, "", false);
    lcd1 = ""; lcd2 = "";                     // force a redraw
  }
  if (!linkOk && millis() - lastHello > HELLO_MS) sendHello();
}

bool pressed(uint8_t pin, bool& prev) {
  bool now = (digitalRead(pin) == LOW);
  bool edge = now && !prev;
  prev = now;
  return edge;
}

// EMERGENCY: the bridge posts the event and classifies it, then the status
// line comes back and the LCD shows the verdict.
void sendEmergency() {
  sendLine(eventLine());
  ackOn = false;             // a new event, even if the last one was dismissed
  level = LV_BREACH;                 // red + buzzer straight away: he suspects an attack
  localEmergency = true;
  category = "UNAUTH ACCESS";
  categoryFromAI = false;
  levelSince = millis();
  Serial.println("# event sent to the bridge");
}

// ============================== display ===================================

void setLeds(bool g, bool y, bool r) {
  digitalWrite(LED_GREEN, g);
  digitalWrite(LED_YELLOW, y);
  digitalWrite(LED_RED, r);
}

void lcdShow(const String& a, const String& b) {
  if (a == lcd1 && b == lcd2) return;
  lcd1 = a; lcd2 = b;
  lcdCmd(0x01);                 // clear
  delay(2);
  lcdCmd(0x80);                 // row 0
  lcdPut(cut16(a));
  lcdCmd(0xC0);                 // row 1
  lcdPut(cut16(b));
}

void drawGraph() {
  if (!graphDev) return;
  graphDev->clearDisplay();
  if (platformOff) { graphDev->display(); return; }

  // Heart-monitor trace. Flat line while it is quiet, a sharp beat for every
  // attack, and the beats keep coming while an attack is still open.
  const int yBase = 44, xStep = 2;
  for (uint8_t i = 1; i < TRACE_N; i++) {
    int x1 = (i - 1) * xStep, x2 = i * xStep;
    int y1 = yBase - trace[i - 1], y2 = yBase - trace[i];
    if (y1 < 2) y1 = 2;
    if (y2 < 2) y2 = 2;
    if (y1 > 57) y1 = 57;
    if (y2 > 57) y2 = 57;
    graphDev->drawLine(x1, y1, x2, y2, SSD1306_WHITE);
  }
  if (blinkOn) graphDev->fillRect(125, yBase - 1, 3, 3, SSD1306_WHITE);  // live write head
  graphDev->drawFastHLine(0, 58, 128, SSD1306_WHITE);

  uint16_t ev = 0;
  for (uint8_t i = 0; i < 12; i++) ev += minuteCounts[i];

  graphDev->setTextSize(1);
  graphDev->setTextColor(SSD1306_WHITE);
  graphDev->setCursor(0, 0);  graphDev->print("ATTACK TRACE");
  graphDev->setCursor(96, 0); graphDev->print((int)ev);
  graphDev->display();
}

void drawGauge() {
  if (!gaugeDev) return;
  uint8_t pct;
  switch (level) {
    case LV_VERIFY:     pct = 45;  break;
    case LV_MITIGATING: pct = 70;  break;
    case LV_MITIGATED:  pct = 20;  break;
    case LV_BREACH:     pct = 100; break;
    default:            pct = 6;   break;
  }
  gaugeDev->clearDisplay();
  if (platformOff) { gaugeDev->display(); return; }
  gaugeDev->drawRect(4, 24, 120, 18, SSD1306_WHITE);
  int w = (120 * pct) / 100;
  if (w > 0) gaugeDev->fillRect(4, 24, w, 18, SSD1306_WHITE);
  gaugeDev->setTextSize(1);
  gaugeDev->setTextColor(SSD1306_WHITE);
  gaugeDev->setCursor(4, 10);  gaugeDev->print("THREAT");
  gaugeDev->setCursor(92, 10); gaugeDev->print((int)pct); gaugeDev->print("%");
  bool active = (level == LV_VERIFY || level == LV_MITIGATING || level == LV_BREACH);
  if (active && blinkOn) gaugeDev->fillCircle(64, 52, 5, SSD1306_WHITE);
  else                   gaugeDev->drawCircle(64, 52, 5, SSD1306_WHITE);
  gaugeDev->display();
}

void updateOutputs() {
  if (platformOff) {
    setLeds(false, false, false);
    if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
    lcdShow("PLATFORM OFF", "PRESS NORMAL");
    return;
  }

  if (!linkOk) {
    // No PC, but the emergency button must still scream: it is the one thing
    // that has to work when the laptop is closed.
    if (level == LV_BREACH) {
      setLeds(false, false, true);
      lcdShow("EMERGENCY", "NO LINK TO PC");
      return;
    }
    setLeds(true, false, false);
    if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
    lcdShow("USB MODE", "WAITING FOR PC");
    return;
  }

  switch (level) {
    case LV_NONE:
      setLeds(true, false, false);
      if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
      lcdShow("NO ATTACK", "ALL CLEAR");
      break;
    case LV_VERIFY:
      setLeds(false, blinkOn, false);
      if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
      lcdShow((categoryFromAI ? "AI:" : "EV:") + category, "VERIFYING...");
      break;
    case LV_MITIGATING:
      setLeds(false, blinkOn, false);
      if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
      lcdShow((categoryFromAI ? "AI:" : "EV:") + category, "MITIGATING...");
      break;
    case LV_MITIGATED:
      setLeds(true, false, false);
      if (buzzOn) { noTone(BUZZER_PIN); buzzOn = false; }
      lcdShow("ATTACK MITIGATED", category);
      break;
    case LV_BREACH:
      setLeds(false, false, true);
      if (localEmergency) lcdShow("EMERGENCY", "CHECKING...");
      else                lcdShow("BREACH DETECTED", "NOT MITIGATED");
      break;
  }
}

// =============================== setup ====================================

void i2cScan(TwoWire& bus, const char* name) {
  for (uint8_t a = 1; a < 127; a++) {
    bus.beginTransmission(a);
    if (bus.endTransmission() == 0) {
      Serial.print("# "); Serial.print(name); Serial.print(" found 0x"); Serial.println(a, HEX);
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("# BOOT - station2 v14 (USB mode)");

  pinMode(LED_GREEN, OUTPUT);  pinMode(LED_YELLOW, OUTPUT);  pinMode(LED_RED, OUTPUT);
  setLeds(false, false, false);
  pinMode(BUZZER_PIN, OUTPUT); noTone(BUZZER_PIN);
  pinMode(BTN_NORMAL, INPUT_PULLUP);
  pinMode(BTN_OFF, INPUT_PULLUP);
  pinMode(BTN_EMERG, INPUT_PULLUP);
  delay(20);
  Serial.print("# buttons NORMAL="); Serial.print(digitalRead(BTN_NORMAL));
  Serial.print(" OFF=");             Serial.print(digitalRead(BTN_OFF));
  Serial.println("  (1 = released, 0 = pressed)");
  sniffSetup();

  Wire.begin(OLED1_SDA, OLED1_SCL);
  Wire1.begin(OLED2_SDA, OLED2_SCL);
  i2cScan(Wire, "Wire ");
  i2cScan(Wire1, "Wire1");

  bool ok1 = oled1.begin(SSD1306_SWITCHCAPVCC, 0x3C);
  bool ok2 = oled2.begin(SSD1306_SWITCHCAPVCC, 0x3C, true, false);
  if (!ok1) Serial.println("# OLED on 21/22 not found");
  if (!ok2) Serial.println("# OLED on 32/33 not found");
  if (ok1 && ok2)      { graphDev = &oled1; gaugeDev = &oled2; }
  else if (ok1)        { graphDev = &oled1; }
  else if (ok2)        { graphDev = &oled2; }
  else                 { Serial.println("# no OLED found, the LCD still works"); }
  if (graphDev) { graphDev->setRotation(0); graphDev->setTextColor(SSD1306_WHITE); }
  if (gaugeDev) { gaugeDev->setRotation(0); gaugeDev->setTextColor(SSD1306_WHITE); }

  Wire1.setClock(100000);       // one clock for the whole 32/33 bus
  lcdInit();
  lcdShow("USB MODE", "WAITING FOR PC");

  for (uint8_t i = 0; i < 12; i++) minuteCounts[i] = 0;
  drawGraph(); drawGauge();

  sendHello();
  lastHeartbeat = millis();
  updateOutputs();
}

// ========================= emergency button ===============================
// His wiring stays exactly as it is. The board watches every unused input pin,
// so the emergency button works whichever of them it is actually on, and the
// serial window prints the pin it fired from.
const uint8_t SNIFF[] = {2, 13, 14, 16, 17, 25, 26};
#define SNIFF_N (sizeof(SNIFF) / sizeof(SNIFF[0]))
bool sniffPrev[SNIFF_N];
bool sniffDead[SNIFF_N];

void sniffSetup() {
  for (uint8_t i = 0; i < SNIFF_N; i++) {
    pinMode(SNIFF[i], INPUT_PULLUP);
  }
  delay(30);
  for (uint8_t i = 0; i < SNIFF_N; i++) {
    bool low = (digitalRead(SNIFF[i]) == LOW);
    sniffPrev[i] = low;
    sniffDead[i] = low;          // already low with nothing pressed: not usable
    Serial.print("# pin "); Serial.print(SNIFF[i]);
    Serial.println(low ? " = LOW at boot (skipped, stuck or onboard LED)" : " = HIGH (armed)");
  }
}

bool emergencyPressed() {
  bool hit = false;
  for (uint8_t i = 0; i < SNIFF_N; i++) {
    if (sniffDead[i]) continue;
    bool low = (digitalRead(SNIFF[i]) == LOW);
    if (low && !sniffPrev[i]) {
      Serial.print("# EMERGENCY button on pin "); Serial.println(SNIFF[i]);
      hit = true;
    }
    sniffPrev[i] = low;
  }
  return hit;
}

// =============================== loop =====================================

bool prevNormal = false, prevOff = false, prevEmerg = false;

void loop() {
  unsigned long now = millis();

  if (now - lastBlink > 400) { lastBlink = now; blinkOn = !blinkOn; }

  if (!linkOk && level == LV_BREACH && now - levelSince > 25000UL) {
    setLevel(LV_NONE, "", false);      // nobody answered: stop screaming, go quiet
    lcdShow("USB MODE", "WAITING FOR PC");
  }

  if (lastMinuteRoll == 0) lastMinuteRoll = now;
  if (now - lastMinuteRoll >= 60000UL) {
    lastMinuteRoll += 60000UL;
    for (uint8_t k = 0; k < 11; k++) threatHist[k] = threatHist[k + 1];
    threatHist[11] = 0;
  }

  if (lastTraceShift == 0) lastTraceShift = now;
  if (now - lastTraceShift >= 120UL) {          // 64 samples = ~7.7 s of trace
    lastTraceShift += 120UL;
    for (uint8_t k = 0; k < TRACE_N - 1; k++) trace[k] = trace[k + 1];

    bool open = (level == LV_VERIFY || level == LV_MITIGATING || level == LV_BREACH);
    unsigned long beatGap = (level == LV_BREACH) ? 700UL : 1400UL;
    if (open && now - lastBeatAt >= beatGap) { beatPhase = 0; lastBeatAt = now; }

    int8_t v = 0;
    if (beatPhase < 5) v = QRS[beatPhase++];
    else               beatPhase = 255;
    trace[TRACE_N - 1] = v;
  }

  readSerial();
  checkLink();

  // ---- buttons ----
  if (emergencyPressed()) {
    Serial.println("# button: EMERGENCY");
    platformOff = false;
    String was = activeMode;
    activeMode = "hunting";
    postMode("hunting", was.c_str(), "Emergency button pressed at station 2, suspected attack");
    sendEmergency();
  }
  if (pressed(BTN_OFF, prevOff)) {
    Serial.println("# button: OFF");
    platformOff = true;
    level = LV_NONE;
    lcd1 = ""; lcd2 = "";
    heartbeat("maintenance");
    postMode("maintenance", activeMode.c_str(), "Station 2 switched the platform off, press NORMAL to restore");
    lcdShow("PLATFORM OFF", "PRESS NORMAL");
  }
  if (pressed(BTN_NORMAL, prevNormal)) {
    Serial.println("# button: NORMAL");
    platformOff = false;
    acknowledgeEvent();        // dismiss the event on the LCD for good
    heartbeat("online");
    postMode(activeMode.c_str(), "maintenance", "NORMAL pressed at station 2, platform restored");
    sendHello();               // ask the bridge for a status right away
  }

  // ---- platform link ----
  if (!platformOff && now - lastHeartbeat >= HEARTBEAT_MS) heartbeat("online");

  // ---- outputs ----
  updateOutputs();

  if (level == LV_BREACH && !platformOff) {
    if (now - lastBuzz >= 300) {
      lastBuzz = now;
      buzzOn = !buzzOn;
      if (buzzOn) tone(BUZZER_PIN, 2200);
      else        noTone(BUZZER_PIN);
    }
  } else if (buzzOn) {
    noTone(BUZZER_PIN);
    buzzOn = false;
  }

  if (now - lastScreen >= SCREEN_MS) {
    lastScreen = now;
    drawGraph();
    drawGauge();
  }
}
