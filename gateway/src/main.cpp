// =====================================================================
// SENTINEL SECURITY GATEWAY
// ELEGOO Smart Robot Car V4 camera module (ESP32-S3 + OV5640)
// =====================================================================
//
// Replaces the factory camera firmware. Keeps what the robot needs
// (Wi-Fi AP, camera stream, TCP command server on port 100, UART link to
// the UNO) and puts a zero-trust check in front of the UNO:
//
//   Wi-Fi client --TCP 100--> [ GATEWAY ] --UART 9600--> Arduino UNO
//                                 |
//        only frames  SEN1|<seq>|<json>|<HMAC-SHA256 hex>\n
//        with a valid HMAC (shared key) and seq > last accepted seq
//        are forwarded. Everything else is REJECTED and raises an ALARM.
//
// The UNO firmware and its JSON command format are unchanged.
//
// Ports:
//   80   /Test, /stream   MJPEG camera stream (used by the Admin proxy)
//   81   /, /security     status page + JSON security counters
//        /capture         single JPEG
//   100  command server   (authenticated SEN1 frames + {Heartbeat})
// =====================================================================

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "esp_camera.h"
#include "esp_http_server.h"
#include "esp_mac.h"
#include "driver/gpio.h"
#include "mbedtls/md.h"
#include "sentinel_secret.h"

// ---------------------------------------------------------------------
// HARDWARE (found with tools/pin_probe on this robot)
// ---------------------------------------------------------------------

// Camera: ESP32-S3-EYE style pin map, OV5640 sensor (PID 0x5640)
#define CAM_PIN_PWDN   -1
#define CAM_PIN_RESET  -1
#define CAM_PIN_XCLK   15
#define CAM_PIN_SIOD    4
#define CAM_PIN_SIOC    5
#define CAM_PIN_D7     16
#define CAM_PIN_D6     17
#define CAM_PIN_D5     18
#define CAM_PIN_D4     12
#define CAM_PIN_D3     10
#define CAM_PIN_D2      8
#define CAM_PIN_D1      9
#define CAM_PIN_D0     11
#define CAM_PIN_VSYNC   6
#define CAM_PIN_HREF    7
#define CAM_PIN_PCLK   13

// UART to the UNO. ELEGOO has not published the ESP32-S3 module pinout,
// so on first boot on the robot the gateway finds the pins itself by
// sending the harmless STOP command {"N":100} and listening for the
// UNO's reply, then stores them in flash. Set both to fixed GPIO numbers
// here to skip auto-detection.
#define UNO_TX_PIN_FIXED  40   // found on this robot 2026-11-21
#define UNO_RX_PIN_FIXED   3
const uint32_t UNO_BAUD = 9600;

// ---------------------------------------------------------------------
// NETWORK / PROTOCOL
// ---------------------------------------------------------------------

const uint8_t  AP_CHANNEL = 9;            // same as factory firmware
const char*    AP_PASSWORD = "";          // factory: open (attacker is assumed
                                          // to know the password anyway)
const uint16_t CMD_PORT = 100;
const int      MAX_CLIENTS = 4;
const uint32_t CLIENT_IDLE_TIMEOUT_MS = 5000;   // no data -> drop
const uint32_t HEARTBEAT_INTERVAL_MS = 1000;
const size_t   FRAME_LINE_MAX = 300;
const char*    FRAME_VERSION = "SEN1";
const char*    STOP_JSON = "{\"N\":100}";
// Harmless query used to find the UNO UART: "is the car on the ground?"
// Both old and new ELEGOO UNO firmware answer it ({7_true}/{7_false}).
const char*    PROBE_JSON = "{\"H\":\"7\",\"N\":23}";

// =====================================================================
// SECURITY STATE
// =====================================================================

Preferences prefs;

uint32_t lastAcceptedSeq = 0;
uint32_t lastPersistedSeq = 0;
uint32_t lastPersistMs = 0;

uint32_t acceptedCount = 0;
uint32_t alarmCount = 0;

enum RejectReason {
    R_UNSIGNED = 0,     // plain ELEGOO JSON (no SEN1 frame)
    R_MALFORMED,        // not a valid SEN1 frame
    R_BAD_SIGNATURE,    // HMAC does not match (no key / tampered)
    R_REPLAY,           // seq <= last accepted seq
    R_BAD_PAYLOAD,      // signed, but payload is not a single flat JSON object
    R_OVERSIZE,         // line too long
    R_COUNT
};

const char* REASON_NAMES[R_COUNT] = {
    "UNSIGNED", "MALFORMED", "BAD_SIGNATURE", "REPLAY", "BAD_PAYLOAD", "OVERSIZE"
};

uint32_t rejectCounts[R_COUNT] = {0};

struct AlarmRecord {
    uint32_t ms;
    uint8_t reason;
    IPAddress ip;
    uint32_t seq;
};
const int ALARM_LOG_SIZE = 10;
AlarmRecord alarmLog[ALARM_LOG_SIZE];
int alarmLogNext = 0;

SemaphoreHandle_t stateMutex;   // protects counters/log for the HTTP task

// UART link to the UNO
int unoTx = -1, unoRx = -1;
bool unoReady = false;

// =====================================================================
// HMAC-SHA256
// =====================================================================

bool hmacSha256(const uint8_t* key, size_t keyLen,
                const uint8_t* msg, size_t msgLen, uint8_t out[32]) {
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return mbedtls_md_hmac(info, key, keyLen, msg, msgLen, out) == 0;
}

int hexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hexDecode32(const char* hex, uint8_t out[32]) {
    for (int i = 0; i < 32; i++) {
        int hi = hexNibble(hex[2 * i]), lo = hexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

// Constant-time comparison: run time does not depend on where the
// first differing byte is, so timing does not leak the correct MAC.
bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

bool hmacSelfTest() {
    // RFC 4231 test case 2
    const char* key = "Jefe";
    const char* data = "what do ya want for nothing?";
    const uint8_t expected[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24,
        0x26, 0x08, 0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27,
        0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};
    uint8_t mac[32];
    hmacSha256((const uint8_t*)key, strlen(key), (const uint8_t*)data,
               strlen(data), mac);
    return memcmp(mac, expected, 32) == 0;
}

// =====================================================================
// UART TO UNO
// =====================================================================

const int UART_CANDIDATES[] = {1, 2, 3, 14, 21, 38, 39, 40, 41, 42, 43, 44,
                               45, 46, 47, 48};
const int NUM_UART_CANDIDATES = sizeof(UART_CANDIDATES) / sizeof(int);

// Sends STOP on txPin, returns the candidate pin that toggled the most.
int uartListenForReply(int txPin, int* edgesOut) {
    int levels[NUM_UART_CANDIDATES];
    int edges[NUM_UART_CANDIDATES] = {0};

    for (int i = 0; i < NUM_UART_CANDIDATES; i++) {
        int p = UART_CANDIDATES[i];
        if (p == txPin) { levels[i] = -1; continue; }
        pinMode(p, INPUT_PULLUP);
    }
    delay(5);
    for (int i = 0; i < NUM_UART_CANDIDATES; i++)
        if (levels[i] != -1) levels[i] = gpio_get_level((gpio_num_t)UART_CANDIDATES[i]);

    Serial1.begin(UNO_BAUD, SERIAL_8N1, -1, txPin);
    delay(10);
    Serial1.print(PROBE_JSON);
    Serial1.flush();

    uint32_t start = millis();
    while (millis() - start < 700) {
        for (int i = 0; i < NUM_UART_CANDIDATES; i++) {
            if (levels[i] < 0) continue;
            int v = gpio_get_level((gpio_num_t)UART_CANDIDATES[i]);
            if (v != levels[i]) { edges[i]++; levels[i] = v; }
        }
    }
    Serial1.end();
    pinMode(txPin, INPUT);

    int best = -1, bestEdges = 0;
    for (int i = 0; i < NUM_UART_CANDIDATES; i++)
        if (edges[i] > bestEdges) { bestEdges = edges[i]; best = UART_CANDIDATES[i]; }
    *edgesOut = bestEdges;
    return best;
}

bool uartConfirm(int tx, int rx) {
    Serial1.begin(UNO_BAUD, SERIAL_8N1, rx, tx);
    delay(20);
    while (Serial1.available()) Serial1.read();
    Serial1.print(PROBE_JSON);
    String reply;
    uint32_t start = millis();
    while (millis() - start < 800)
        while (Serial1.available()) reply += (char)Serial1.read();
    Serial1.end();
    Serial.printf("[UNO] Confirm TX=%d RX=%d reply=\"%s\"\n", tx, rx, reply.c_str());
    return reply.indexOf('}') >= 0;
}

bool uartAutoDetect() {
    Serial.println("[UNO] Searching for the UNO UART link (sending a ground-sensor query only)...");
    for (int i = 0; i < NUM_UART_CANDIDATES; i++) {
        int tx = UART_CANDIDATES[i];
        int edges = 0;
        int rx = uartListenForReply(tx, &edges);
        if (rx >= 0 && edges > 0) {
            Serial.printf("[UNO]   query on GPIO%d -> %d edges on GPIO%d\n", tx, edges, rx);
        }
        if (rx >= 0 && edges >= 8 && uartConfirm(tx, rx)) {
            unoTx = tx;
            unoRx = rx;
            prefs.putInt("uno_tx", unoTx);
            prefs.putInt("uno_rx", unoRx);
            Serial.printf("[UNO] Found: TX=GPIO%d RX=GPIO%d (saved)\n", unoTx, unoRx);
            return true;
        }
    }
    Serial.println("[UNO] Not found (module not on robot / robot off / switch not on 'Cam').");

    // Diagnostic: an idle UART line (or a level-shifter pull-up) holds
    // its pin HIGH. With a weak internal pull-DOWN, unconnected pins read
    // LOW, so any pin reading HIGH is wired to something external.
    String high = "";
    for (int i = 0; i < NUM_UART_CANDIDATES; i++) {
        int p = UART_CANDIDATES[i];
        pinMode(p, INPUT_PULLDOWN);
    }
    delay(20);
    for (int i = 0; i < NUM_UART_CANDIDATES; i++) {
        int p = UART_CANDIDATES[i];
        if (gpio_get_level((gpio_num_t)p)) high += " GPIO" + String(p);
        pinMode(p, INPUT);
    }
    Serial.printf("[UNO] Pins held HIGH externally:%s\n",
                  high.length() ? high.c_str() : " none");
    return false;
}

// The UNO's 2021 parser appends EVERY byte to its buffer until it sees
// '}' (it does not wait for '{'). The glitch on the TX pin when the UART
// starts arrives as a junk byte, which would corrupt the next command.
// Sending a lone '}' makes the UNO discard that junk (it prints
// "error:deserializeJson" once), so real commands then parse cleanly.
void unoFlushParser() {
    delay(50);
    Serial1.print("}");
    Serial1.flush();
    delay(100);
    while (Serial1.available()) Serial1.read();
}

void uartStart() {
    Serial1.begin(UNO_BAUD, SERIAL_8N1, unoRx, unoTx);
    unoFlushParser();
    unoReady = true;
    Serial.printf("[UNO] UART ready on TX=GPIO%d RX=GPIO%d @ %lu\n",
                  unoTx, unoRx, (unsigned long)UNO_BAUD);
}

void unoSend(const char* json) {
    if (!unoReady) return;
    Serial1.print(json);
}

// =====================================================================
// CLIENTS
// =====================================================================

struct CmdClient {
    WiFiClient sock;
    bool active = false;
    bool authorized = false;     // sent at least one valid frame
    IPAddress ip;
    uint32_t connectedMs = 0;
    uint32_t lastRxMs = 0;
    uint32_t lastHbTxMs = 0;
    char line[FRAME_LINE_MAX + 1];
    size_t len = 0;
    bool rawJson = false;        // collecting a {...} message (no SEN1 frame)
};

WiFiServer cmdServer(CMD_PORT);
// clients[0..MAX_CLIENTS-1] = Wi-Fi TCP clients.
// clients[USB_TEST_SLOT]    = bench-test input typed on the USB serial
//                             port. It goes through exactly the same
//                             checks (physical USB access is outside the
//                             threat model). It never has a socket.
const int USB_TEST_SLOT = MAX_CLIENTS;
CmdClient clients[MAX_CLIENTS + 1];
int authorizedSlot = -1;          // client that last sent a valid command

void clientSend(CmdClient& c, const char* s) {
    if (c.active && c.sock.connected()) c.sock.print(s);
}

// Push alarm notification to every authorized client (the Admin)
void broadcastAlarm(const char* msg) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].active && clients[i].authorized) clientSend(clients[i], msg);
}

// ---------------------------------------------------------------------
// ALARM LIGHT: robot's top RGB LEDs turn red when a command is rejected.
// ---------------------------------------------------------------------
// The UNO's lighting command switches it out of driving mode, so the
// light is only used while the robot is idle (last authorized command
// was STOP, or none for a while). Otherwise an attacker could stop a
// moving robot just by triggering alarms. The alarm itself (log,
// counters, dashboard) is raised either way.
const char* ALARM_LIGHT_JSON = "{\"N\":7,\"D1\":0,\"D2\":255,\"D3\":0,\"D4\":0,\"T\":3000}";
const uint32_t ALARM_LIGHT_MS = 3000;
const uint32_t IDLE_AFTER_MS = 1500;   // no authorized command for this long = idle

uint32_t lastAuthorizedMs = 0;
bool lastAuthorizedWasStop = true;
bool alarmLightPending = false;
bool alarmLightOn = false;
uint32_t alarmLightSince = 0;

void noteAcceptedCommand(const char* json) {
    lastAuthorizedMs = millis();
    lastAuthorizedWasStop = (strcmp(json, STOP_JSON) == 0);
    if (!lastAuthorizedWasStop) alarmLightOn = false;   // Admin took over the UNO
}

bool robotIsIdle() {
    return lastAuthorizedWasStop || millis() - lastAuthorizedMs > IDLE_AFTER_MS;
}

// "No" head-shake, then red light. The camera head sits on UNO servo 1
// (pan); N:5 takes the angle in degrees (clamped 10..170) and needs
// ~500 ms per move, so steps are 600 ms apart.
// The UNO's built-in RGB routine clears the LEDs every loop unless it is
// in lighting mode, and any other command (servo, drive) leaves that
// mode. So the light cannot stay on during the shake: shake first, then
// glow red for 3 s (UNO firmware is intentionally left unchanged).
struct AlarmStep { uint32_t atMs; const char* json; };
const AlarmStep ALARM_SEQUENCE[] = {
    {   0, "{\"N\":5,\"D1\":1,\"D2\":60}"  },         // look right
    { 600, "{\"N\":5,\"D1\":1,\"D2\":120}" },         // look left
    {1200, "{\"N\":5,\"D1\":1,\"D2\":60}"  },
    {1800, "{\"N\":5,\"D1\":1,\"D2\":120}" },
    {2400, "{\"N\":5,\"D1\":1,\"D2\":90}"  },         // back to centre
    {3000, ALARM_LIGHT_JSON },                       // red light for 3 s
};
const int ALARM_STEPS = sizeof(ALARM_SEQUENCE) / sizeof(ALARM_SEQUENCE[0]);
const uint32_t ALARM_REACTION_MS = 6200;            // then restore normal light
const uint32_t ALARM_COOLDOWN_MS = 1000;            // gap before the next reaction

int alarmStepNext = 0;
uint32_t alarmLightEndedMs = 0;

// Called from the gateway task loop
void serviceAlarmLight() {
    // Start a reaction (ignored while one is already running, so an
    // attacker cannot keep the head shaking by spamming bad commands)
    if (alarmLightPending) {
        alarmLightPending = false;
        if (!alarmLightOn && unoReady && robotIsIdle() &&
            millis() - alarmLightEndedMs > ALARM_COOLDOWN_MS) {
            alarmLightOn = true;
            alarmLightSince = millis();
            alarmStepNext = 0;
            Serial.println("[ALARM] Robot reaction: red light + head shake");
        }
    }

    if (!alarmLightOn) return;

    // Abort if the Admin started driving (noteAcceptedCommand clears the
    // flag) or the robot is no longer idle
    if (!robotIsIdle()) { alarmLightOn = false; alarmLightEndedMs = millis(); return; }

    uint32_t t = millis() - alarmLightSince;
    while (alarmStepNext < ALARM_STEPS && t >= ALARM_SEQUENCE[alarmStepNext].atMs) {
        unoSend(ALARM_SEQUENCE[alarmStepNext].json);
        alarmStepNext++;
    }

    // Done: return the UNO to standby (normal light)
    if (t > ALARM_REACTION_MS) {
        alarmLightOn = false;
        alarmLightEndedMs = millis();
        unoSend(STOP_JSON);
    }
}

void raiseAlarm(CmdClient& c, RejectReason reason, uint32_t seq) {
    alarmLightPending = true;
    xSemaphoreTake(stateMutex, portMAX_DELAY);
    alarmCount++;
    rejectCounts[reason]++;
    alarmLog[alarmLogNext] = {millis(), (uint8_t)reason, c.ip, seq};
    alarmLogNext = (alarmLogNext + 1) % ALARM_LOG_SIZE;
    uint32_t total = alarmCount;
    xSemaphoreGive(stateMutex);

    Serial.printf("[ALARM] #%lu %s from %s (seq %lu) - command REJECTED, not forwarded\n",
                  (unsigned long)total, REASON_NAMES[reason],
                  c.ip.toString().c_str(), (unsigned long)seq);

    char msg[96];
    if (reason == R_REPLAY) {
        // Include the last accepted seq so a legitimate Admin whose
        // counter fell behind (e.g. lost flash write) can resync.
        // Sequence numbers are not secret; this does not help an attacker,
        // who still cannot sign a frame.
        snprintf(msg, sizeof(msg), "{REJECTED|REPLAY|%lu}", (unsigned long)lastAcceptedSeq);
    } else {
        snprintf(msg, sizeof(msg), "{REJECTED|%s}", REASON_NAMES[reason]);
    }
    clientSend(c, msg);

    snprintf(msg, sizeof(msg), "{ALARM|%lu|%s|%s|%lu}", (unsigned long)total,
             REASON_NAMES[reason], c.ip.toString().c_str(), (unsigned long)seq);
    broadcastAlarm(msg);
}

void persistSeqIfNeeded(bool force = false) {
    if (lastAcceptedSeq == lastPersistedSeq) return;
    if (!force && millis() - lastPersistMs < 1000) return;
    prefs.putUInt("last_seq", lastAcceptedSeq);
    lastPersistedSeq = lastAcceptedSeq;
    lastPersistMs = millis();
}

// A signed payload must be exactly one flat ELEGOO JSON object:
// starts with '{', ends with '}', no other braces, no control chars.
bool payloadIsSafe(const char* p, size_t n) {
    if (n < 2 || p[0] != '{' || p[n - 1] != '}') return false;
    for (size_t i = 1; i + 1 < n; i++) {
        if (p[i] == '{' || p[i] == '}' || p[i] < 0x20 || p[i] > 0x7e) return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// THE ZERO-TRUST CHECK
// ---------------------------------------------------------------------
void handleFrame(int slot, char* line, size_t n) {

    CmdClient& c = clients[slot];

    // Expect: SEN1|<seq>|<json>|<64 hex>
    char* p1 = (char*)memchr(line, '|', n);
    char* pLast = (char*)memrchr(line, '|', n);
    if (!p1 || pLast == p1) { raiseAlarm(c, R_MALFORMED, 0); return; }
    char* p2 = (char*)memchr(p1 + 1, '|', n - (p1 + 1 - line));
    if (!p2 || p2 >= pLast) { raiseAlarm(c, R_MALFORMED, 0); return; }

    // version
    if ((size_t)(p1 - line) != strlen(FRAME_VERSION) ||
        strncmp(line, FRAME_VERSION, p1 - line) != 0) {
        raiseAlarm(c, R_MALFORMED, 0); return;
    }

    // sequence number
    size_t seqLen = p2 - (p1 + 1);
    if (seqLen == 0 || seqLen > 10) { raiseAlarm(c, R_MALFORMED, 0); return; }
    uint64_t seq64 = 0;
    for (char* q = p1 + 1; q < p2; q++) {
        if (*q < '0' || *q > '9') { raiseAlarm(c, R_MALFORMED, 0); return; }
        seq64 = seq64 * 10 + (*q - '0');
    }
    if (seq64 > 0xFFFFFFFFULL) { raiseAlarm(c, R_MALFORMED, 0); return; }
    uint32_t seq = (uint32_t)seq64;

    // MAC
    size_t macLen = n - (pLast + 1 - line);
    uint8_t theirMac[32];
    if (macLen != 64 || !hexDecode32(pLast + 1, theirMac)) {
        raiseAlarm(c, R_MALFORMED, seq); return;
    }

    // 1) Authenticity + integrity: recompute HMAC over "SEN1|seq|json"
    uint8_t ourMac[32];
    hmacSha256(SENTINEL_HMAC_KEY, sizeof(SENTINEL_HMAC_KEY),
               (const uint8_t*)line, pLast - line, ourMac);
    if (!constantTimeEqual(ourMac, theirMac, 32)) {
        raiseAlarm(c, R_BAD_SIGNATURE, seq); return;
    }

    // 2) Freshness: reject replays
    if (seq <= lastAcceptedSeq) {
        raiseAlarm(c, R_REPLAY, seq); return;
    }

    // 3) Payload must be one plain ELEGOO JSON command
    char* json = p2 + 1;
    size_t jsonLen = pLast - json;
    if (!payloadIsSafe(json, jsonLen)) {
        raiseAlarm(c, R_BAD_PAYLOAD, seq); return;
    }

    // ACCEPT
    lastAcceptedSeq = seq;
    persistSeqIfNeeded(acceptedCount == 0);
    xSemaphoreTake(stateMutex, portMAX_DELAY);
    acceptedCount++;
    xSemaphoreGive(stateMutex);

    c.authorized = true;
    authorizedSlot = slot;

    json[jsonLen] = '\0';
    unoSend(json);
    noteAcceptedCommand(json);
    Serial.printf("[GATEWAY] ACCEPTED seq %lu from %s -> UNO %s%s\n",
                  (unsigned long)seq, c.ip.toString().c_str(), json,
                  unoReady ? "" : "  (UNO UART not found yet!)");
}

void handleRawMessage(int slot, const char* msg) {
    if (strcmp(msg, "{Heartbeat}") == 0) return;   // keep-alive only
    // Plain ELEGOO command without a signature: this is exactly what the
    // stock robot accepted from anyone on the Wi-Fi.
    raiseAlarm(clients[slot], R_UNSIGNED, 0);
}

void processByte(int slot, char ch) {
    CmdClient& c = clients[slot];

    if (c.len == 0 && !c.rawJson) {
        if (ch == '\r' || ch == '\n' || ch == ' ') return;
        if (ch == '{') c.rawJson = true;
    }

    if (c.len >= FRAME_LINE_MAX) {
        raiseAlarm(c, R_OVERSIZE, 0);
        c.len = 0;
        c.rawJson = false;
        return;
    }

    if (c.rawJson) {
        c.line[c.len++] = ch;
        if (ch == '}') {
            c.line[c.len] = '\0';
            handleRawMessage(slot, c.line);
            c.len = 0;
            c.rawJson = false;
        }
        return;
    }

    if (ch == '\n') {
        if (c.len > 0 && c.line[c.len - 1] == '\r') c.len--;
        c.line[c.len] = '\0';
        if (c.len > 0) handleFrame(slot, c.line, c.len);
        c.len = 0;
        return;
    }

    c.line[c.len++] = ch;
}

void dropClient(int slot, const char* why) {
    CmdClient& c = clients[slot];
    Serial.printf("[GATEWAY] Client %s disconnected (%s)%s\n",
                  c.ip.toString().c_str(), why, c.authorized ? " [authorized]" : "");
    c.sock.stop();
    c.active = false;
    if (slot == authorizedSlot) {
        authorizedSlot = -1;
        unoSend(STOP_JSON);   // fail-safe: controller gone -> stop robot
        Serial.println("[SAFETY] Authorized controller left -> STOP sent to UNO");
    }
    c.authorized = false;
}

void acceptNewClients() {
    WiFiClient incoming = cmdServer.accept();
    if (!incoming) return;

    int slot = -1;
    for (int i = 0; i < MAX_CLIENTS; i++) if (!clients[i].active) { slot = i; break; }

    // Full: evict the oldest UNAUTHORIZED client so an attacker cannot
    // lock the Admin out simply by holding all connections open.
    if (slot < 0) {
        uint32_t oldest = UINT32_MAX;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!clients[i].authorized && clients[i].connectedMs < oldest) {
                oldest = clients[i].connectedMs;
                slot = i;
            }
        }
        if (slot < 0) { incoming.stop(); return; }
        dropClient(slot, "evicted: slots full");
    }

    CmdClient& c = clients[slot];
    c.sock = incoming;
    c.sock.setNoDelay(true);
    c.active = true;
    c.authorized = false;
    c.ip = incoming.remoteIP();
    c.connectedMs = c.lastRxMs = c.lastHbTxMs = millis();
    c.len = 0;
    c.rawJson = false;

    Serial.printf("[GATEWAY] Client connected from %s (slot %d)\n",
                  c.ip.toString().c_str(), slot);
    clientSend(c, "{GATEWAY|SEN1}");
}

// USB-only diagnostics (physical access is outside the threat model):
//   #uart <tx> <rx> <baud>   send the ground-sensor query, dump raw reply
//   #use  <tx> <rx>          set + save the UNO UART pins (9600)
void runDiagnostic(const String& cmd) {
    int a = -1, b = -1;
    long baud = UNO_BAUD;

    if (sscanf(cmd.c_str(), "#uart %d %d %ld", &a, &b, &baud) >= 2) {
        Serial1.end();
        Serial1.begin(baud, SERIAL_8N1, b, a);
        unoFlushParser();
        Serial1.print(PROBE_JSON);
        uint8_t buf[64];
        int n = 0;
        uint32_t start = millis();
        while (millis() - start < 1000 && n < (int)sizeof(buf)) {
            if (Serial1.available()) buf[n++] = Serial1.read();
        }
        Serial1.end();
        Serial.printf("[DIAG] tx=%d rx=%d baud=%ld -> %d bytes:", a, b, baud, n);
        for (int i = 0; i < n; i++) Serial.printf(" %02X", buf[i]);
        Serial.print("  \"");
        for (int i = 0; i < n; i++) Serial.print(isprint(buf[i]) ? (char)buf[i] : '.');
        Serial.println("\"");
        if (unoReady) Serial1.begin(UNO_BAUD, SERIAL_8N1, unoRx, unoTx);
        return;
    }

    if (sscanf(cmd.c_str(), "#use %d %d", &a, &b) == 2) {
        unoTx = a;
        unoRx = b;
        prefs.putInt("uno_tx", unoTx);
        prefs.putInt("uno_rx", unoRx);
        Serial1.end();
        uartStart();
        return;
    }

    Serial.println("[DIAG] commands: #uart <tx> <rx> <baud> | #use <tx> <rx>");
}

void gatewayTask(void*) {

    cmdServer.begin();
    Serial.printf("[GATEWAY] Command server listening on TCP %u\n", CMD_PORT);

    String unoBuf;
    uint32_t lastScan = 0;
    uint32_t lastStationCheck = 0;

    while (true) {

        // UNO link not known yet: retry detection every 15 s
        if (!unoReady && millis() - lastScan > 15000) {
            if (uartAutoDetect()) uartStart();
            lastScan = millis();
        }

        acceptNewClients();

        // Bench-test input from USB serial (same verification path).
        // Lines starting with '#' are local diagnostics (USB only).
        static String diag;
        while (Serial.available()) {
            char ch = (char)Serial.read();
            if (diag.length() || ch == '#') {
                if (ch == '\n') { runDiagnostic(diag); diag = ""; }
                else if (ch != '\r' && diag.length() < 64) diag += ch;
            } else {
                processByte(USB_TEST_SLOT, ch);
            }
        }

        for (int i = 0; i < MAX_CLIENTS; i++) {
            CmdClient& c = clients[i];
            if (!c.active) continue;

            if (!c.sock.connected()) { dropClient(i, "closed"); continue; }

            int budget = 512;
            while (c.sock.available() && budget-- > 0) {
                processByte(i, (char)c.sock.read());
                c.lastRxMs = millis();
                if (!c.active) break;
            }
            if (!c.active) continue;

            if (millis() - c.lastRxMs > CLIENT_IDLE_TIMEOUT_MS) {
                dropClient(i, "idle timeout");
                continue;
            }

            if (millis() - c.lastHbTxMs > HEARTBEAT_INTERVAL_MS) {
                clientSend(c, "{Heartbeat}");
                c.lastHbTxMs = millis();
            }
        }

        // Relay UNO replies (e.g. {ok}, {12_ok}) to the authorized client
        if (unoReady) {
            while (Serial1.available()) {
                char ch = (char)Serial1.read();
                if (ch == '{') unoBuf = "";
                unoBuf += ch;
                if (ch == '}') {
                    if (authorizedSlot >= 0) clientSend(clients[authorizedSlot], unoBuf.c_str());
                    unoBuf = "";
                }
                if (unoBuf.length() > 64) unoBuf = "";
            }
        }

        // Fail-safe (as factory firmware): nobody on Wi-Fi -> STOP
        if (millis() - lastStationCheck > 1000) {
            lastStationCheck = millis();
            static bool hadStations = false;
            bool hasStations = WiFi.softAPgetStationNum() > 0;
            if (hadStations && !hasStations) {
                unoSend(STOP_JSON);
                Serial.println("[SAFETY] No Wi-Fi stations -> STOP sent to UNO");
            }
            hadStations = hasStations;
        }

        persistSeqIfNeeded();
        serviceAlarmLight();
        vTaskDelay(pdMS_TO_TICKS(2));
    }
}

// =====================================================================
// CAMERA + HTTP
// =====================================================================

bool cameraOk = false;

bool cameraInit() {
    camera_config_t c = {};
    c.pin_pwdn = CAM_PIN_PWDN;   c.pin_reset = CAM_PIN_RESET;
    c.pin_xclk = CAM_PIN_XCLK;
    c.pin_sccb_sda = CAM_PIN_SIOD; c.pin_sccb_scl = CAM_PIN_SIOC;
    c.pin_d7 = CAM_PIN_D7; c.pin_d6 = CAM_PIN_D6; c.pin_d5 = CAM_PIN_D5;
    c.pin_d4 = CAM_PIN_D4; c.pin_d3 = CAM_PIN_D3; c.pin_d2 = CAM_PIN_D2;
    c.pin_d1 = CAM_PIN_D1; c.pin_d0 = CAM_PIN_D0;
    c.pin_vsync = CAM_PIN_VSYNC; c.pin_href = CAM_PIN_HREF; c.pin_pclk = CAM_PIN_PCLK;
    c.xclk_freq_hz = 20000000;
    c.ledc_timer = LEDC_TIMER_0;
    c.ledc_channel = LEDC_CHANNEL_0;
    c.pixel_format = PIXFORMAT_JPEG;
    c.frame_size = FRAMESIZE_VGA;     // 640x480: smooth over the Admin proxy
    c.jpeg_quality = 14;
    c.fb_count = 2;
    c.fb_location = CAMERA_FB_IN_PSRAM;
    c.grab_mode = CAMERA_GRAB_LATEST;

    esp_err_t err = esp_camera_init(&c);
    if (err != ESP_OK) {
        Serial.printf("[CAMERA] Init failed 0x%x\n", err);
        return false;
    }
    Serial.println("[CAMERA] OV5640 ready (VGA JPEG)");
    return true;
}

#define PART_BOUNDARY "123456789000000000000987654321"
static const char* STREAM_CONTENT_TYPE = "multipart/x-mixed-replace;boundary=" PART_BOUNDARY;
static const char* STREAM_BOUNDARY = "\r\n--" PART_BOUNDARY "\r\n";
static const char* STREAM_PART = "Content-Type: image/jpeg\r\nContent-Length: %u\r\n\r\n";

esp_err_t streamHandler(httpd_req_t* req) {
    if (!cameraOk) { httpd_resp_send_500(req); return ESP_FAIL; }
    httpd_resp_set_type(req, STREAM_CONTENT_TYPE);
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    char part[64];
    while (true) {
        camera_fb_t* fb = esp_camera_fb_get();
        if (!fb) { vTaskDelay(pdMS_TO_TICKS(10)); continue; }
        esp_err_t r = httpd_resp_send_chunk(req, STREAM_BOUNDARY, strlen(STREAM_BOUNDARY));
        if (r == ESP_OK) {
            size_t hl = snprintf(part, sizeof(part), STREAM_PART, fb->len);
            r = httpd_resp_send_chunk(req, part, hl);
        }
        if (r == ESP_OK) r = httpd_resp_send_chunk(req, (const char*)fb->buf, fb->len);
        esp_camera_fb_return(fb);
        if (r != ESP_OK) break;   // viewer left
    }
    return ESP_OK;
}

esp_err_t captureHandler(httpd_req_t* req) {
    camera_fb_t* fb = cameraOk ? esp_camera_fb_get() : nullptr;
    if (!fb) { httpd_resp_send_500(req); return ESP_FAIL; }
    httpd_resp_set_type(req, "image/jpeg");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    esp_err_t r = httpd_resp_send(req, (const char*)fb->buf, fb->len);
    esp_camera_fb_return(fb);
    return r;
}

String securityJson() {
    xSemaphoreTake(stateMutex, portMAX_DELAY);
    String j = "{\"device\":\"SENTINEL_GATEWAY\",\"scheme\":\"HMAC-SHA256+SEQ\"";
    j += ",\"accepted\":" + String(acceptedCount);
    j += ",\"alarms\":" + String(alarmCount);
    j += ",\"last_accepted_seq\":" + String(lastAcceptedSeq);
    j += ",\"rejected\":{";
    for (int i = 0; i < R_COUNT; i++) {
        if (i) j += ",";
        j += "\"" + String(REASON_NAMES[i]) + "\":" + String(rejectCounts[i]);
    }
    j += "},\"recent_alarms\":[";
    bool first = true;
    for (int k = 0; k < ALARM_LOG_SIZE; k++) {
        int idx = (alarmLogNext - 1 - k + ALARM_LOG_SIZE) % ALARM_LOG_SIZE;
        const AlarmRecord& a = alarmLog[idx];
        if (a.ms == 0) continue;
        if (!first) j += ",";
        first = false;
        j += "{\"age_s\":" + String((millis() - a.ms) / 1000);
        j += ",\"reason\":\"" + String(REASON_NAMES[a.reason]) + "\"";
        j += ",\"ip\":\"" + a.ip.toString() + "\"";
        j += ",\"seq\":" + String(a.seq) + "}";
    }
    j += "],\"uno_uart\":";
    j += unoReady ? ("\"TX" + String(unoTx) + "/RX" + String(unoRx) + "\"") : "null";
    j += ",\"camera\":";
    j += cameraOk ? "true" : "false";
    j += ",\"clients\":" + String(WiFi.softAPgetStationNum());
    j += "}";
    xSemaphoreGive(stateMutex);
    return j;
}

esp_err_t securityHandler(httpd_req_t* req) {
    String j = securityJson();
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    return httpd_resp_send(req, j.c_str(), j.length());
}

esp_err_t indexHandler(httpd_req_t* req) {
    String page =
        "<!DOCTYPE html><html><head><meta name=viewport content='width=device-width'>"
        "<title>SENTINEL Gateway</title></head><body style='font-family:sans-serif'>"
        "<h2>SENTINEL Security Gateway</h2>"
        "<p>Robot commands are accepted only with a valid HMAC-SHA256 signature "
        "and a fresh sequence number.</p><pre>" + securityJson() + "</pre>"
        "<p><a href='/security'>/security (JSON)</a></p></body></html>";
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, page.c_str(), page.length());
}

void startHttp() {
    // Port 80: camera stream only (a stream occupies its server's task)
    httpd_handle_t streamServer = nullptr;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = 80;
    cfg.ctrl_port = 32768;
    if (httpd_start(&streamServer, &cfg) == ESP_OK) {
        httpd_uri_t test = {"/Test", HTTP_GET, streamHandler, nullptr};
        httpd_uri_t stream = {"/stream", HTTP_GET, streamHandler, nullptr};
        httpd_register_uri_handler(streamServer, &test);
        httpd_register_uri_handler(streamServer, &stream);
        Serial.println("[HTTP] Camera stream on :80 /Test and /stream");
    }

    // Port 81: status, security counters, single capture
    httpd_handle_t infoServer = nullptr;
    httpd_config_t cfg2 = HTTPD_DEFAULT_CONFIG();
    cfg2.server_port = 81;
    cfg2.ctrl_port = 32769;
    if (httpd_start(&infoServer, &cfg2) == ESP_OK) {
        httpd_uri_t idx = {"/", HTTP_GET, indexHandler, nullptr};
        httpd_uri_t sec = {"/security", HTTP_GET, securityHandler, nullptr};
        httpd_uri_t cap = {"/capture", HTTP_GET, captureHandler, nullptr};
        httpd_register_uri_handler(infoServer, &idx);
        httpd_register_uri_handler(infoServer, &sec);
        httpd_register_uri_handler(infoServer, &cap);
        Serial.println("[HTTP] Security status on :81 /security");
    }
}

// =====================================================================
// SETUP / LOOP
// =====================================================================

void setup() {
    Serial.begin(115200);
    delay(1500);

    Serial.println();
    Serial.println("====================================");
    Serial.println("   SENTINEL SECURITY GATEWAY (S3)");
    Serial.println("====================================");

    stateMutex = xSemaphoreCreateMutex();
    prefs.begin("sentinel_gw", false);

    if (!hmacSelfTest()) {
        // Never run with broken crypto: the gateway would be fail-open.
        Serial.println("[HMAC] RFC 4231 SELF-TEST FAILED - refusing to start.");
        while (true) delay(1000);
    }
    Serial.println("[HMAC] RFC 4231 self-test: PASS");

    lastAcceptedSeq = prefs.getUInt("last_seq", 0);
    lastPersistedSeq = lastAcceptedSeq;
    Serial.printf("[SEQ] Last accepted sequence restored: %lu\n",
                  (unsigned long)lastAcceptedSeq);

    cameraOk = cameraInit();

    // Wi-Fi AP with the same name as the factory firmware
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    char ssid[32];
    snprintf(ssid, sizeof(ssid), "ELEGOO-%02X%02X%02X%02X%02X%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    WiFi.mode(WIFI_AP);
    WiFi.setSleep(false);
    WiFi.softAP(ssid, AP_PASSWORD, AP_CHANNEL, 0, 8);
    Serial.printf("[WIFI] AP %s on channel %u, IP %s\n", ssid, AP_CHANNEL,
                  WiFi.softAPIP().toString().c_str());

    startHttp();

    // UNO UART: fixed pins, saved pins, or auto-detect (in gateway task)
    if (UNO_TX_PIN_FIXED >= 0 && UNO_RX_PIN_FIXED >= 0) {
        unoTx = UNO_TX_PIN_FIXED;
        unoRx = UNO_RX_PIN_FIXED;
    } else {
        unoTx = prefs.getInt("uno_tx", -1);
        unoRx = prefs.getInt("uno_rx", -1);
    }
    if (unoTx >= 0 && unoRx >= 0) uartStart();

    xTaskCreatePinnedToCore(gatewayTask, "Gateway", 8192, nullptr, 3, nullptr, 1);

    Serial.println("[GATEWAY] Ready - unauthenticated commands will be rejected.");
}

void loop() {
    // Status line every 10 s
    static uint32_t last = 0;
    if (millis() - last > 10000) {
        last = millis();
        Serial.printf("[STATUS] accepted %lu | alarms %lu | last seq %lu | UNO %s | stations %d\n",
                      (unsigned long)acceptedCount, (unsigned long)alarmCount,
                      (unsigned long)lastAcceptedSeq,
                      unoReady ? "linked" : "NOT FOUND",
                      WiFi.softAPgetStationNum());
    }
    delay(50);
}
