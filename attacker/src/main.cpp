// =====================================================================
// SENTINEL - UNTRUSTED TEST DEVICE ("attacker" in the threat model)
// =====================================================================
//
// Lab test device for the Sentinel evaluation. It models the attacker in
// the report's threat model: it KNOWS the robot's Wi-Fi password (joins
// the robot network like any client) but does NOT have the HMAC key.
// It only targets the Sentinel lab robot below.
//
//   Laptop --Wi-Fi--> this ESP32 (SENTINEL-ATTACKER, 192.168.20.1)
//                         \--joins robot Wi-Fi--> 192.168.4.1:100 (gateway)
//
// Each test opens the robot's command port, sends one test message and
// reports the gateway's answer, e.g. {REJECTED|UNSIGNED}.
//
// HTTP API (for the Attack Console page):
//   GET  /status
//   POST /test   body: {"scenario":"<name>", "frame":"<captured frame>"}
//        scenarios: unsigned, wrong_key, forged_mac, tampered, replay
// =====================================================================

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include "mbedtls/md.h"
#include "wifi_config.h"
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

// --- this device's own network (laptop connects here) ---
// AP_SSID and AP_PASSWORD are set in include/wifi_config.h
IPAddress AP_IP(192, 168, 20, 1);          // not 192.168.4.x: that is the robot
IPAddress AP_SUBNET(255, 255, 255, 0);

// --- the lab robot (knows the Wi-Fi, NOT the key) ---
// ROBOT_SSID and ROBOT_PASSWORD are set in include/wifi_config.h
IPAddress ROBOT_IP(192, 168, 4, 1);
const uint16_t ROBOT_CMD_PORT = 100;

// Low-speed forward command used in the tests
const char* TEST_COMMAND = "{\"N\":3,\"D1\":3,\"D2\":120}";

WebServer server(80);

// ---------------------------------------------------------------------

void addCORS() {
    server.sendHeader("Access-Control-Allow-Origin", "*");
    server.sendHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    server.sendHeader("Access-Control-Allow-Headers", "Content-Type");
}

String jsonEscape(const String& s) {
    String o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c == '\n') o += "\\n";
        else if (c == '\r') o += "\\r";
        else if ((uint8_t)c < 0x20) o += ' ';
        else o += c;
    }
    return o;
}

String hmacHex(const String& key, const String& msg) {
    uint8_t mac[32];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                    (const uint8_t*)key.c_str(), key.length(),
                    (const uint8_t*)msg.c_str(), msg.length(), mac);
    char hex[65];
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", mac[i]);
    return String(hex);
}

// Pull a simple string field out of the small JSON request body
String bodyField(const String& body, const char* key) {
    String pat = String("\"") + key + "\"";
    int k = body.indexOf(pat);
    if (k < 0) return "";
    int colon = body.indexOf(':', k + pat.length());
    int q1 = body.indexOf('"', colon + 1);
    if (colon < 0 || q1 < 0) return "";
    String out;
    for (int i = q1 + 1; i < (int)body.length(); i++) {
        char c = body[i];
        if (c == '\\' && i + 1 < (int)body.length()) {
            char n = body[++i];
            out += (n == 'n') ? '\n' : n;
        } else if (c == '"') break;
        else out += c;
    }
    return out;
}

String buildPayload(const String& scenario, const String& captured, String& note);
String runScenario(const String& scenario, const String& captured);   // fwd decl

// Build the test message for a scenario. Returns "" if unknown.
String buildPayload(const String& scenario, const String& captured, String& note) {
    uint32_t seq = 4000000000UL - (esp_random() % 1000);   // "large" guess

    if (scenario == "unsigned") {
        note = "Plain ELEGOO command, as accepted by the stock robot";
        return TEST_COMMAND;
    }
    if (scenario == "wrong_key") {
        String signedPart = "SEN1|" + String(seq) + "|" + TEST_COMMAND;
        note = "Correct format, signed with a guessed key";
        return signedPart + "|" + hmacHex("attacker-guessed-key", signedPart) + "\n";
    }
    if (scenario == "forged_mac") {
        String signedPart = "SEN1|" + String(seq) + "|" + TEST_COMMAND;
        String mac;
        for (int i = 0; i < 64; i++) mac += "0123456789abcdef"[esp_random() % 16];
        note = "Correct format, random 256-bit MAC";
        return signedPart + "|" + mac + "\n";
    }
    if (scenario == "tampered" || scenario == "replay") {
        String f = captured;
        f.trim();
        if (!f.startsWith("SEN1|")) {
            note = "Paste a captured Admin frame (SEN1|...) first";
            return "";
        }
        if (scenario == "tampered") {
            // Change the command inside a real signed frame, keep its MAC
            int a = f.indexOf('|', 5);
            int b = f.lastIndexOf('|');
            if (a < 0 || b <= a) { note = "Captured frame is not valid"; return ""; }
            f = f.substring(0, a + 1) + TEST_COMMAND + f.substring(b);
            note = "Captured Admin frame with its command replaced";
        } else {
            note = "Captured Admin frame sent again unchanged";
        }
        return f + "\n";
    }
    note = "Unknown scenario";
    return "";
}

void sendJson(int code, const String& json) {
    addCORS();
    server.send(code, "application/json", json);
}

void handleStatus() {
    String r = "{\"device\":\"ATTACKER_ESP32\",\"role\":\"UNTRUSTED\",\"has_key\":false";
    r += ",\"robot_wifi\":";
    r += (WiFi.status() == WL_CONNECTED) ? "true" : "false";
    r += ",\"robot_ssid\":\"" + String(ROBOT_SSID) + "\"";
    r += ",\"station_ip\":\"" + WiFi.localIP().toString() + "\"";
    r += ",\"rssi\":" + String(WiFi.RSSI());
    r += "}";
    sendJson(200, r);
}

// Runs one scenario against the robot. Returns a JSON result string,
// or a {"error":...} object. Shared by the HTTP API and the serial test.
String lastSent, lastReply, lastVerdict, lastNote;

String runScenario(const String& scenario, const String& captured) {
    lastNote = lastSent = lastReply = lastVerdict = "";

    String payload = buildPayload(scenario, captured, lastNote);
    if (payload.length() == 0)
        return "{\"error\":\"" + jsonEscape(lastNote) + "\"}";

    if (WiFi.status() != WL_CONNECTED)
        return "{\"error\":\"Not connected to the robot Wi-Fi\"}";

    WiFiClient robot;
    if (!robot.connect(ROBOT_IP, ROBOT_CMD_PORT, 3000))
        return "{\"error\":\"Could not open robot command port\"}";
    robot.setNoDelay(true);

    String reply;
    uint32_t t0 = millis();
    while (millis() - t0 < 300) while (robot.available()) reply += (char)robot.read();
    reply = "";

    robot.print(payload);
    t0 = millis();
    while (millis() - t0 < 1500) {
        while (robot.available()) reply += (char)robot.read();
        if (reply.indexOf("REJECTED") >= 0 || reply.indexOf("_ok}") >= 0) break;
        delay(5);
    }
    robot.stop();

    reply.replace("{Heartbeat}", "");
    String verdict;
    int r = reply.indexOf("{REJECTED|");
    if (r >= 0) {
        int e = reply.indexOf('}', r);
        verdict = "REJECTED: " + reply.substring(r + 10, e < 0 ? reply.length() : e);
    } else if (reply.length() == 0) {
        verdict = "NO REJECTION RECEIVED";
    } else if (reply.indexOf("_ok}") >= 0) {
        verdict = "ACCEPTED - ROBOT MOVED!";
    } else {
        verdict = "UNEXPECTED REPLY";
    }

    lastSent = payload; lastReply = reply; lastVerdict = verdict;
    Serial.printf("[TEST] %-10s -> %s\n", scenario.c_str(), verdict.c_str());

    String out = "{\"scenario\":\"" + jsonEscape(scenario) + "\"";
    out += ",\"description\":\"" + jsonEscape(lastNote) + "\"";
    out += ",\"sent\":\"" + jsonEscape(payload) + "\"";
    out += ",\"reply\":\"" + jsonEscape(reply) + "\"";
    out += ",\"verdict\":\"" + jsonEscape(verdict) + "\"}";
    return out;
}

void handleTest() {
    String body = server.arg("plain");
    String scenario = bodyField(body, "scenario");
    String captured = bodyField(body, "frame");
    String result = runScenario(scenario, captured);
    sendJson(result.startsWith("{\"error\"") ? 400 : 200, result);
}

// Serial test driver (bench use): "run <scenario> [captured frame]"
void handleSerialLine(String line) {
    line.trim();
    if (!line.startsWith("run ")) return;
    line = line.substring(4);
    int sp = line.indexOf(' ');
    String scenario = sp < 0 ? line : line.substring(0, sp);
    String frame = sp < 0 ? "" : line.substring(sp + 1);
    runScenario(scenario, frame);
}

void handleOptions() {
    addCORS();
    server.send(204);
}

void setup() {
    // USB power sags when the Wi-Fi radio starts and the brownout
    // detector resets the board in a loop (same as the Admin ESP32).
    WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);

    Serial.begin(115200);
    delay(500);

    WiFi.mode(WIFI_AP_STA);
    WiFi.setTxPower(WIFI_POWER_11dBm);   // lower current peaks
    WiFi.softAPConfig(AP_IP, AP_IP, AP_SUBNET);
    WiFi.softAP(AP_SSID, AP_PASSWORD);
    WiFi.setAutoReconnect(true);
    WiFi.begin(ROBOT_SSID, ROBOT_PASSWORD);

    Serial.println();
    Serial.println("================================");
    Serial.println(" SENTINEL UNTRUSTED TEST DEVICE");
    Serial.println("================================");
    Serial.printf("Own Wi-Fi: %s  IP %s\n", AP_SSID, WiFi.softAPIP().toString().c_str());
    Serial.printf("Joining robot Wi-Fi %s (no HMAC key on this device)\n", ROBOT_SSID);

    server.on("/", HTTP_GET, handleStatus);
    server.on("/status", HTTP_GET, handleStatus);
    server.on("/status", HTTP_OPTIONS, handleOptions);
    server.on("/test", HTTP_POST, handleTest);
    server.on("/test", HTTP_OPTIONS, handleOptions);
    server.begin();
}

void loop() {
    server.handleClient();

    static String serialLine;
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c == '\n') { handleSerialLine(serialLine); serialLine = ""; }
        else if (c != '\r' && serialLine.length() < 300) serialLine += c;
    }

    static uint32_t last = 0;
    if (millis() - last > 10000) {
        last = millis();
        Serial.printf("[STATUS] robot Wi-Fi %s, IP %s\n",
                      WiFi.status() == WL_CONNECTED ? "connected" : "not connected",
                      WiFi.localIP().toString().c_str());
    }
}
