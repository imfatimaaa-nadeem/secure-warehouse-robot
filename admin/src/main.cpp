
#include <Arduino.h>
#include <WiFi.h>
#include <lwip/sockets.h>
#include <Preferences.h>
#include "mbedtls/md.h"
#include "sentinel_secret.h"
#include "wifi_config.h"
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

// ==========================================
// SENTINEL NETWORK CONFIGURATION
// ==========================================

// ADMIN_SSID, ADMIN_PASSWORD, ROBOT_SSID and ROBOT_PASSWORD are set in
// include/wifi_config.h (copy wifi_config.example.h)

// Robot camera network
IPAddress CAMERA_IP(192, 168, 4, 1);
const uint16_t CAMERA_PORT = 80;

// Admin network
IPAddress ADMIN_IP(192, 168, 10, 1);
IPAddress ADMIN_GATEWAY(192, 168, 10, 1);
IPAddress ADMIN_SUBNET(255, 255, 255, 0);

// Robot command server (TCP server on the gateway)
const uint16_t ROBOT_CMD_PORT = 100;

// Servers
WiFiServer apiServer(80);
WiFiServer cameraServer(8081);

// ==========================================
// ROBOT COMMAND LINK STATE
// ==========================================

// sendRobotJson() is the single exit point to the robot. Every command
// is signed (HMAC-SHA256) and given a sequence number before it leaves.

const size_t ROBOT_MSG_MAX = 128;

// Movement commands must be refreshed by the dashboard (hold-to-drive).
// If no refresh arrives within this time the Admin stops the robot.
const uint32_t MOTION_TIMEOUT_MS = 1000;

// The robot disconnects clients that stop sending {Heartbeat}, so we
// send one proactively at this interval. (The robot on this unit does
// not send heartbeats itself, so we must NOT rely on receiving them.)
const uint32_t HEARTBEAT_INTERVAL_MS = 1000;

const char* STOP_JSON = "{\"N\":100}";

// ==========================================
// HMAC-SHA256 COMMAND AUTHENTICATION
// ==========================================
//
// Wire format (one line per command):
//
//   SEN1|<seq>|<elegoo json>|<hmac hex>\n
//
//   hmac = HMAC-SHA256(SENTINEL_HMAC_KEY, "SEN1|<seq>|<elegoo json>")
//
// The gateway recomputes the HMAC, compares it in constant time, checks
// seq > last accepted seq, and only then forwards <elegoo json> to the UNO.
// (Stock ELEGOO firmware only extracts the {...} part, so these frames
// still drive an unmodified robot - useful before the gateway exists.)

const char* FRAME_VERSION = "SEN1";
const size_t FRAME_MAX = 256;

bool hmacReady = false;              // set by the boot self-test

bool hmacSha256(const uint8_t* key, size_t keyLen,
                const uint8_t* msg, size_t msgLen, uint8_t out[32]) {
    const mbedtls_md_info_t* info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return mbedtls_md_hmac(info, key, keyLen, msg, msgLen, out) == 0;
}

void toHex(const uint8_t* in, size_t len, char* out) {
    static const char* digits = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i]     = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

// RFC 4231 conformance check (test cases 1 and 2)
bool hmacSelfTest() {
    uint8_t mac[32];
    char hex[65];

    uint8_t key1[20];
    memset(key1, 0x0b, sizeof(key1));
    const char* data1 = "Hi There";
    hmacSha256(key1, sizeof(key1), (const uint8_t*)data1, strlen(data1), mac);
    toHex(mac, 32, hex);
    bool tc1 = strcmp(hex,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0;

    const char* key2 = "Jefe";
    const char* data2 = "what do ya want for nothing?";
    hmacSha256((const uint8_t*)key2, strlen(key2),
               (const uint8_t*)data2, strlen(data2), mac);
    toHex(mac, 32, hex);
    bool tc2 = strcmp(hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0;

    Serial.printf("[HMAC] RFC 4231 test case 1: %s\n", tc1 ? "PASS" : "FAIL");
    Serial.printf("[HMAC] RFC 4231 test case 2: %s\n", tc2 ? "PASS" : "FAIL");
    return tc1 && tc2;
}

// ---------- persistent sequence numbers ----------
// Writing flash on every command would wear it out, so we reserve
// sequence numbers in blocks: NVS stores the top of the reserved block.
// After a reboot we continue ABOVE that value, so a sequence number is
// never reused (the gateway would treat a reused one as a replay).

Preferences prefs;
const uint32_t SEQ_BLOCK = 100;
uint32_t nextSeq = 1;
uint32_t seqReservedUntil = 0;

volatile uint32_t lastSeqSent = 0;
char lastMacHex[65] = "";

void seqInit() {
    prefs.begin("sentinel", false);
    uint32_t stored = prefs.getUInt("seq_hi", 0);
    nextSeq = stored + 1;
    seqReservedUntil = stored + SEQ_BLOCK;
    prefs.putUInt("seq_hi", seqReservedUntil);
    Serial.printf("[SEQ] Resuming at sequence %lu (reserved up to %lu)\n",
                  (unsigned long)nextSeq, (unsigned long)seqReservedUntil);
}

// Call only after a frame using nextSeq was actually sent.
void seqCommit() {
    nextSeq++;
    if (nextSeq > seqReservedUntil) {
        seqReservedUntil += SEQ_BLOCK;
        prefs.putUInt("seq_hi", seqReservedUntil);
    }
}

// Gateway says it already accepted up to gwLast: continue above it.
void seqResyncAbove(uint32_t gwLast) {
    nextSeq = gwLast + 1;
    seqReservedUntil = nextSeq + SEQ_BLOCK;
    prefs.putUInt("seq_hi", seqReservedUntil);
    Serial.printf("[SEQ] Resynced with gateway: next sequence %lu\n",
                  (unsigned long)nextSeq);
}

// Builds "SEN1|<seq>|<json>|<hmac>\n" using nextSeq (not consumed yet).
bool buildSignedFrame(const char* json, char* frame, size_t frameLen,
                      char* macHexOut) {

    if (!hmacReady) return false;

    char signedPart[FRAME_MAX];
    int n = snprintf(signedPart, sizeof(signedPart), "%s|%lu|%s",
                     FRAME_VERSION, (unsigned long)nextSeq, json);
    if (n <= 0 || n >= (int)sizeof(signedPart)) return false;

    uint8_t mac[32];
    if (!hmacSha256(SENTINEL_HMAC_KEY, sizeof(SENTINEL_HMAC_KEY),
                    (const uint8_t*)signedPart, n, mac)) {
        return false;
    }

    toHex(mac, 32, macHexOut);

    n = snprintf(frame, frameLen, "%s|%s\n", signedPart, macHexOut);
    return n > 0 && n < (int)frameLen;
}

// Mailbox holding only the NEWEST movement command (length-1 queue,
// overwritten). Old commands are never replayed late to the robot.
QueueHandle_t robotQueue = nullptr;

// STOP bypasses the mailbox and is always sent first.
volatile bool stopRequested = false;

volatile bool robotLinkUp = false;
volatile bool motionActive = false;
volatile uint32_t lastMotionRefresh = 0;
volatile uint32_t commandsSent = 0;

// Link diagnostics (also reported in /status)
volatile uint32_t robotRxBytes = 0;
volatile uint32_t robotHeartbeatsRx = 0;
volatile uint32_t robotStalls = 0;

// Sentinel gateway feedback (from the robot's camera ESP32)
volatile bool gatewayDetected = false;
volatile uint32_t gatewayAlarmTotal = 0;
volatile uint32_t adminRejected = 0;
char lastGatewayAlarm[80] = "";
char lastCmdJson[64] = "";        // last signed command sent (for the OLED)
volatile bool demoAlarmRequested = false;   // USB "siren" test command
portMUX_TYPE alarmMux = portMUX_INITIALIZER_UNLOCKED;

uint32_t commandCounter = 0;   // ELEGOO "H" field (command serial number)

// If the robot stops accepting data for this long, reconnect.
const uint32_t WRITE_STALL_TIMEOUT_MS = 1500;

bool sendRobotJson(const char* json, bool urgent = false) {

    if (robotQueue == nullptr || !robotLinkUp) return false;

    if (urgent) {
        // Drop any pending movement and request STOP
        xQueueReset(robotQueue);
        stopRequested = true;
        return true;
    }

    char msg[ROBOT_MSG_MAX];
    strlcpy(msg, json, sizeof(msg));
    xQueueOverwrite(robotQueue, msg);
    return true;
}

// Non-blocking write. Returns:
//   1  = fully sent
//   0  = robot not accepting data right now (try again later)
//  -1  = socket error (link closed)
int robotTryWrite(WiFiClient& robot, const char* s) {

    int fd = robot.fd();
    if (fd < 0) return -1;

    size_t len = strlen(s);
    int r = send(fd, s, len, MSG_DONTWAIT);

    if (r == (int)len) return 1;

    if (r > 0) {
        // Partial write (rare for tiny messages): finish with a short
        // blocking write so the JSON frame is not split.
        robot.setTimeout(200);
        robot.write((const uint8_t*)s + r, len - r);
        return 1;
    }

    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;

    robot.stop();
    return -1;
}

// Owns the TCP socket to the robot. All other code talks to it via
// sendRobotJson().
void robotLinkTask(void* parameter) {

    Serial.println("[ROBOT LINK] Task started.");

    WiFiClient robot;
    String rx;
    uint32_t lastHeartbeat = 0;
    uint32_t stallSince = 0;       // 0 = not stalled
    uint32_t linkSince = 0;
    uint32_t lastReport = 0;
    char pending[ROBOT_MSG_MAX];
    bool havePending = false;

    while (true) {

        // ---------- (re)connect ----------
        if (!robot.connected()) {

            if (robotLinkUp) {
                Serial.println("[ROBOT LINK] Disconnected.");
            }

            robotLinkUp = false;
            gatewayDetected = false;
            motionActive = false;
            havePending = false;
            stopRequested = false;
            xQueueReset(robotQueue);

            if (WiFi.status() != WL_CONNECTED) {
                vTaskDelay(pdMS_TO_TICKS(1000));
                continue;
            }

            Serial.println("[ROBOT LINK] Connecting to 192.168.4.1:100 ...");

            if (!robot.connect(CAMERA_IP, ROBOT_CMD_PORT, 3000)) {
                Serial.println("[ROBOT LINK] Connect failed, retrying.");
                vTaskDelay(pdMS_TO_TICKS(2000));
                continue;
            }

            robot.setNoDelay(true);
            rx = "";
            lastHeartbeat = 0;
            stallSince = 0;
            linkSince = millis();
            lastReport = millis();
            robotLinkUp = true;

            Serial.println("[ROBOT LINK] Connected to robot command port.");

            // Start from a known safe state
            stopRequested = true;
        }

        // ---------- safety watchdog ----------
        if (motionActive &&
            millis() - lastMotionRefresh > MOTION_TIMEOUT_MS) {

            motionActive = false;
            xQueueReset(robotQueue);
            havePending = false;
            stopRequested = true;
            Serial.println("[SAFETY] Motion refresh timeout -> STOP.");
        }

        // ---------- pick next outgoing message ----------
        const char* out = nullptr;
        bool outIsStop = false;
        bool outIsHeartbeat = false;

        if (stopRequested) {
            havePending = false;          // STOP supersedes movement
            out = STOP_JSON;
            outIsStop = true;
        } else {
            if (xQueueReceive(robotQueue, pending, 0) == pdTRUE) {
                havePending = true;       // newer command replaces older
            }
            if (havePending) {
                out = pending;
            } else if (millis() - lastHeartbeat > HEARTBEAT_INTERVAL_MS) {
                out = "{Heartbeat}";
                outIsHeartbeat = true;
            }
        }

        // ---------- sign ----------
        // Every robot command is signed with the next sequence number.
        // Heartbeats are link keep-alives only (never reach the UNO) and
        // stay unsigned. If a write stalls, the retry reuses the same
        // frame/sequence number, which is fine because it was never sent.
        static char frame[FRAME_MAX];
        static char frameMac[65];
        const char* wire = out;

        if (out != nullptr && !outIsHeartbeat) {
            if (!buildSignedFrame(out, frame, sizeof(frame), frameMac)) {
                Serial.println("[HMAC] Signing failed - command dropped.");
                if (outIsStop) stopRequested = false;
                else havePending = false;
                out = nullptr;
            } else {
                wire = frame;
            }
        }

        // ---------- send ----------
        if (out != nullptr) {

            int w = robotTryWrite(robot, wire);

            if (w == 1) {
                stallSince = 0;
                if (outIsHeartbeat) {
                    lastHeartbeat = millis();
                } else {
                    lastSeqSent = nextSeq;
                    strlcpy(lastMacHex, frameMac, sizeof(lastMacHex));
                    portENTER_CRITICAL(&alarmMux);
                    strlcpy(lastCmdJson, out, sizeof(lastCmdJson));
                    portEXIT_CRITICAL(&alarmMux);
                    seqCommit();
                    commandsSent = commandsSent + 1;
                    lastHeartbeat = millis();   // any data keeps link alive
                    Serial.print("[ROBOT TX] ");
                    Serial.print(wire);          // frame already ends in \n
                    if (outIsStop) stopRequested = false;
                    else havePending = false;
                }
            } else if (w == 0) {
                if (stallSince == 0) stallSince = millis();
                if (millis() - stallSince > WRITE_STALL_TIMEOUT_MS) {
                    robotStalls = robotStalls + 1;
                    Serial.println("[ROBOT LINK] Robot is not reading the "
                                   "command socket (stalled) -> reconnecting.");
                    robot.stop();
                    continue;
                }
            } else {
                continue;   // socket error, reconnect next pass
            }
        }

        // ---------- incoming data ----------
        while (robot.available()) {

            char c = robot.read();
            robotRxBytes = robotRxBytes + 1;

            if (c == '{') rx = "";
            rx += c;

            if (c == '}') {
                if (rx == "{Heartbeat}") {
                    robotHeartbeatsRx = robotHeartbeatsRx + 1;
                } else if (rx.startsWith("{GATEWAY|")) {
                    // Sentinel gateway announces itself on connect
                    gatewayDetected = true;
                    Serial.println("[GATEWAY] Robot is protected by the Sentinel gateway.");
                } else if (rx.startsWith("{ALARM|")) {
                    // {ALARM|<total>|<reason>|<ip>|<seq>} : someone sent a
                    // command the gateway rejected
                    String body = rx.substring(7, rx.length() - 1);
                    int a = body.indexOf('|');
                    gatewayAlarmTotal = body.substring(0, a).toInt();
                    String detail = body.substring(a + 1);   // reason|ip|seq
                    portENTER_CRITICAL(&alarmMux);
                    strlcpy(lastGatewayAlarm, detail.c_str(), sizeof(lastGatewayAlarm));
                    portEXIT_CRITICAL(&alarmMux);
                    Serial.printf("[ALARM] Gateway rejected a command: %s (total %lu)\n",
                                  detail.c_str(), (unsigned long)gatewayAlarmTotal);
                } else if (rx.startsWith("{REJECTED|")) {
                    // One of OUR frames was rejected (e.g. sequence out of sync)
                    adminRejected = adminRejected + 1;
                    Serial.print("[GATEWAY] Our command was REJECTED: ");
                    Serial.println(rx);

                    // {REJECTED|REPLAY|<gateway last seq>} -> our counter is
                    // behind the gateway's. Jump ahead (bounded, so a forged
                    // message cannot push us to the end of the counter range).
                    if (rx.startsWith("{REJECTED|REPLAY|")) {
                        uint32_t gwLast = strtoul(rx.c_str() + 17, nullptr, 10);
                        if (gwLast >= nextSeq && gwLast - nextSeq < 1000000UL) {
                            seqResyncAbove(gwLast);
                            // The rejected command was lost: resend a STOP
                            // with the corrected sequence (fail-safe state).
                            xQueueReset(robotQueue);
                            havePending = false;
                            motionActive = false;
                            stopRequested = true;
                        }
                    }
                } else {
                    Serial.print("[ROBOT RX] ");
                    Serial.println(rx);
                }
                rx = "";
            }

            if (rx.length() > ROBOT_MSG_MAX) rx = "";
        }

        // ---------- periodic diagnostics ----------
        if (millis() - lastReport > 5000) {
            lastReport = millis();
            Serial.printf("[ROBOT LINK] up %lus | cmds sent %lu | rx bytes %lu"
                          " | robot heartbeats %lu | stalls %lu\n",
                          (unsigned long)((millis() - linkSince) / 1000),
                          (unsigned long)commandsSent,
                          (unsigned long)robotRxBytes,
                          (unsigned long)robotHeartbeatsRx,
                          (unsigned long)robotStalls);
        }

        vTaskDelay(pdMS_TO_TICKS(5));
    }
}

// ==========================================
// DASHBOARD COMMAND -> ELEGOO JSON
// ==========================================

// Very small JSON field readers (the dashboard body is tiny and fixed).
String jsonStringField(const String& body, const char* key) {
    String pattern = String("\"") + key + "\"";
    int k = body.indexOf(pattern);
    if (k < 0) return "";
    int colon = body.indexOf(':', k + pattern.length());
    int q1 = body.indexOf('"', colon + 1);
    int q2 = body.indexOf('"', q1 + 1);
    if (colon < 0 || q1 < 0 || q2 < 0) return "";
    return body.substring(q1 + 1, q2);
}

int jsonIntField(const String& body, const char* key, int fallback) {
    String pattern = String("\"") + key + "\"";
    int k = body.indexOf(pattern);
    if (k < 0) return fallback;
    int colon = body.indexOf(':', k + pattern.length());
    if (colon < 0) return fallback;
    return body.substring(colon + 1).toInt();
}

// Returns false for unknown commands.
// isMotion = true for commands that must be refreshed (hold-to-drive).
bool buildElegooJson(const String& command, int speedPercent,
                     char* out, size_t outLen, bool& isMotion) {

    isMotion = false;

    speedPercent = constrain(speedPercent, 0, 100);
    int speed = map(speedPercent, 0, 100, 0, 255);

    // N=3: continuous car control. D1: 1=left 2=right 3=forward 4=backward
    int direction = 0;
    if (command == "FORWARD")       direction = 3;
    else if (command == "BACKWARD") direction = 4;
    else if (command == "LEFT")     direction = 1;
    else if (command == "RIGHT")    direction = 2;

    commandCounter++;

    if (direction != 0) {
        isMotion = true;
        snprintf(out, outLen,
                 "{\"H\":\"%lu\",\"N\":3,\"D1\":%d,\"D2\":%d}",
                 (unsigned long)commandCounter, direction, speed);
        return true;
    }

    if (command == "STOP" || command == "EMERGENCY_STOP" ||
        command == "LINE_FOLLOW_STOP") {
        strlcpy(out, STOP_JSON, outLen);
        return true;
    }

    // N=101 D1=1: line-tracking mode
    if (command == "LINE_FOLLOW_START") {
        strlcpy(out, "{\"N\":101,\"D1\":1}", outLen);
        return true;
    }

    commandCounter--;
    return false;
}

void sendHttpJson(WiFiClient& client, int code, const char* reason,
                  const String& body) {
    client.printf("HTTP/1.1 %d %s\r\n", code, reason);
    client.print("Content-Type: application/json\r\n");
    client.print("Access-Control-Allow-Origin: *\r\n");
    client.print("Connection: close\r\n");
    client.printf("Content-Length: %u\r\n\r\n", body.length());
    client.print(body);
}

void handleCommandRequest(WiFiClient& client, const String& body) {

    String command = jsonStringField(body, "command");
    int speed = jsonIntField(body, "speed", 50);

    char json[ROBOT_MSG_MAX];
    bool isMotion = false;

    if (!buildElegooJson(command, speed, json, sizeof(json), isMotion)) {
        sendHttpJson(client, 400, "Bad Request",
                     "{\"status\":\"REJECTED\",\"reason\":\"UNKNOWN_COMMAND\"}");
        Serial.printf("[API] Unknown command '%s'\n", command.c_str());
        return;
    }

    if (!hmacReady) {
        sendHttpJson(client, 503, "Service Unavailable",
                     "{\"status\":\"FAILED\",\"reason\":\"HMAC_SELFTEST_FAILED\"}");
        return;
    }

    if (!robotLinkUp) {
        sendHttpJson(client, 503, "Service Unavailable",
                     "{\"status\":\"FAILED\",\"reason\":\"ROBOT_LINK_DOWN\"}");
        return;
    }

    bool isStop = (strcmp(json, STOP_JSON) == 0);

    if (isMotion) {
        lastMotionRefresh = millis();
        motionActive = true;
    } else if (isStop) {
        motionActive = false;
    }

    if (!sendRobotJson(json, isStop)) {
        sendHttpJson(client, 503, "Service Unavailable",
                     "{\"status\":\"FAILED\",\"reason\":\"QUEUE_FULL\"}");
        return;
    }

    String response = "{\"status\":\"FORWARDED\",\"command\":\"";
    response += command;
    response += "\",\"robot_json\":";
    // robot_json is itself valid JSON, embed it as a string
    String escaped = json;
    escaped.replace("\"", "\\\"");
    response += "\"" + escaped + "\"";
    response += ",\"authenticated\":true";
    response += ",\"scheme\":\"HMAC-SHA256\"";
    response += ",\"last_seq\":" + String(lastSeqSent);
    response += "}";

    sendHttpJson(client, 200, "OK", response);
}

// ==========================================
// DASHBOARD API
// ==========================================

void handleAPI() {
    WiFiClient client = apiServer.accept();

    if (!client) return;

    client.setTimeout(2000);

    String request = client.readStringUntil('\n');
    request.trim();

    // Consume remaining HTTP headers (remember Content-Length for POST)
    int contentLength = 0;
    while (client.connected()) {
        String line = client.readStringUntil('\n');
        if (line == "\r" || line.length() == 0) break;
        String lower = line;
        lower.toLowerCase();
        if (lower.startsWith("content-length:")) {
            contentLength = lower.substring(15).toInt();
        }
    }

    if (request.startsWith("OPTIONS ")) {

        // CORS preflight for POST /command with JSON body
        client.print("HTTP/1.1 204 No Content\r\n");
        client.print("Access-Control-Allow-Origin: *\r\n");
        client.print("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        client.print("Access-Control-Allow-Headers: Content-Type\r\n");
        client.print("Access-Control-Max-Age: 600\r\n");
        client.print("Connection: close\r\n\r\n");

    } else if (request.startsWith("POST /command")) {

        String body;
        contentLength = constrain(contentLength, 0, 512);
        unsigned long start = millis();
        while ((int)body.length() < contentLength &&
               millis() - start < 2000) {
            if (client.available()) body += (char)client.read();
            else delay(1);
        }

        handleCommandRequest(client, body);

    } else if (request.startsWith("GET /status")) {

        bool robotConnected = (WiFi.status() == WL_CONNECTED);

        String response = "{";
        response += "\"admin_online\":true,";
        response += "\"robot_connected\":";
        response += robotConnected ? "true," : "false,";
        response += "\"robot_ip\":\"";
        response += WiFi.gatewayIP().toString();
        response += "\",";
        response += "\"admin_ip\":\"";
        response += WiFi.softAPIP().toString();
        response += "\",";
        response += "\"camera_stream\":\"/camera\",";
        response += "\"command_link\":";
        response += robotLinkUp ? "true," : "false,";
        response += "\"motion_active\":";
        response += motionActive ? "true," : "false,";
        response += "\"commands_sent\":";
        response += String(commandsSent);
        response += ",\"robot_rx_bytes\":" + String(robotRxBytes);
        response += ",\"robot_stalls\":" + String(robotStalls);
        char alarmCopy[80];
        portENTER_CRITICAL(&alarmMux);
        strlcpy(alarmCopy, lastGatewayAlarm, sizeof(alarmCopy));
        portEXIT_CRITICAL(&alarmMux);
        response += ",\"gateway_verifying\":";
        response += gatewayDetected ? "true" : "false";
        response += ",\"gateway_alarms\":" + String(gatewayAlarmTotal);
        response += ",\"last_alarm\":\"" + String(alarmCopy) + "\"";
        response += ",\"admin_rejected\":" + String(adminRejected);
        response += ",\"authentication\":\"HMAC-SHA256\"";
        response += ",\"hmac_selftest\":";
        response += hmacReady ? "true" : "false";
        response += ",\"last_seq\":" + String(lastSeqSent);
        response += ",\"last_mac\":\"" + String(lastMacHex).substring(0, 16) + "\"";
        response += "}";

        client.println("HTTP/1.1 200 OK");
        client.println("Content-Type: application/json");
        client.println("Access-Control-Allow-Origin: *");
        client.println("Connection: close");
        client.print("Content-Length: ");
        client.println(response.length());
        client.println();
        client.print(response);

    } else if (request.startsWith("GET /")) {

        String page =
            "<!DOCTYPE html><html><head>"
            "<title>SENTINEL Admin</title>"
            "</head><body>"
            "<h2>SENTINEL Admin ESP32</h2>"
            "<p>Admin dashboard connection successful.</p>"
            "<p>Camera preview:</p>"
            "<img src='http://192.168.10.1:8081/camera' "
            "style='width:90%;max-width:640px;'>"
            "</body></html>";

        client.println("HTTP/1.1 200 OK");
        client.println("Content-Type: text/html");
        client.println("Connection: close");
        client.print("Content-Length: ");
        client.println(page.length());
        client.println();
        client.print(page);

    } else {

        client.println("HTTP/1.1 404 Not Found");
        client.println("Connection: close");
        client.println();
    }

    delay(2);
    client.stop();
}

// ==========================================
// CAMERA STREAM PROXY
// ==========================================

void cameraProxyTask(void* parameter) {

    Serial.println("[CAMERA] Proxy task started.");

    while (true) {

        WiFiClient downstream = cameraServer.accept();

        if (!downstream) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        downstream.setNoDelay(true);
        downstream.setTimeout(2000);

        Serial.println("[CAMERA] Dashboard requested camera stream.");

        // Read browser request
        String request = downstream.readStringUntil('\n');
        request.trim();

        // Consume browser headers
        while (downstream.connected()) {
            String line = downstream.readStringUntil('\n');
            if (line == "\r" || line.length() == 0) break;
        }

        if (!request.startsWith("GET /camera")) {

            downstream.println("HTTP/1.1 404 Not Found");
            downstream.println("Connection: close");
            downstream.println();
            downstream.stop();

            continue;
        }

        // Check robot connection
        if (WiFi.status() != WL_CONNECTED) {

            downstream.println("HTTP/1.1 503 Service Unavailable");
            downstream.println("Connection: close");
            downstream.println();
            downstream.stop();

            Serial.println("[CAMERA] Robot gateway unavailable.");
            continue;
        }

        // Connect to robot camera
        WiFiClient upstream;

        Serial.println("[CAMERA] Connecting to robot camera...");

        if (!upstream.connect(CAMERA_IP, CAMERA_PORT, 5000)) {

            downstream.println("HTTP/1.1 502 Bad Gateway");
            downstream.println("Connection: close");
            downstream.println();
            downstream.stop();

            Serial.println("[CAMERA] Camera connection failed.");
            continue;
        }

        upstream.setNoDelay(true);

        // Request the confirmed ELEGOO MJPEG endpoint
        upstream.print(
            "GET /Test HTTP/1.0\r\n"
            "Host: 192.168.4.1\r\n"
            "Connection: close\r\n"
            "\r\n"
        );

        Serial.println("[CAMERA] Streaming camera response.");

        // Forward the camera's HTTP response and MJPEG data
        uint8_t buffer[1024];

        while (downstream.connected() && upstream.connected()) {

            int availableBytes = upstream.available();

            if (availableBytes > 0) {

                int bytesRead = upstream.read(
                    buffer,
                    min(availableBytes, (int)sizeof(buffer))
                );

                if (bytesRead > 0) {
                    downstream.write(buffer, bytesRead);
                }

            } else {
                vTaskDelay(pdMS_TO_TICKS(1));
            }
        }

        upstream.stop();
        downstream.stop();

        Serial.println("[CAMERA] Stream connection closed.");
    }
}

// ==========================================
// OLED STATUS DISPLAY + BUZZER
// ==========================================
//
// 0.96" SSD1306 128x64 OLED on I2C (SDA = GPIO21, SCL = GPIO22, 3V3, GND)
// Passive buzzer on GPIO25 (+) and GND (-)
//
// Screens:
//   normal  - robot link, gateway status, last signed command + seq
//   attack  - flashing "ATTACK BLOCKED" with reason, attacker IP, count
//             (+ three beeps) whenever the gateway reports a rejection

#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

const int OLED_SDA = 21;
const int OLED_SCL = 22;
const uint8_t OLED_ADDR = 0x3C;
const int BUZZER_PIN = 25;

const uint32_t ATTACK_SCREEN_MS = 5000;

Adafruit_SSD1306 oled(128, 64, &Wire, -1);
bool oledOk = false;

// Turn the ELEGOO JSON into a short human label
String commandLabel(const char* json) {
    String j = json;
    if (j.length() == 0) return "-";
    if (j.indexOf("\"N\":100") >= 0) return "STOP";
    if (j.indexOf("\"N\":101") >= 0) return "LINE FOLLOW";
    if (j.indexOf("\"N\":3") >= 0) {
        if (j.indexOf("\"D1\":3") >= 0) return "FORWARD";
        if (j.indexOf("\"D1\":4") >= 0) return "BACKWARD";
        if (j.indexOf("\"D1\":1") >= 0) return "LEFT";
        if (j.indexOf("\"D1\":2") >= 0) return "RIGHT";
    }
    return "CMD";
}

void beep(int freq, int ms) {
    tone(BUZZER_PIN, freq);
    vTaskDelay(pdMS_TO_TICKS(ms));
    noTone(BUZZER_PIN);
}

// Attack siren: 3 rising/falling sweeps between 1.8 and 4 kHz (~2 s).
// Passive buzzers are loudest in the 2-4 kHz range.
void alarmBeeps() {
    for (int sweep = 0; sweep < 3; sweep++) {
        for (int f = 1800; f <= 4000; f += 100) {   // wail up
            tone(BUZZER_PIN, f);
            vTaskDelay(pdMS_TO_TICKS(14));
        }
        for (int f = 4000; f >= 1800; f -= 100) {   // and back down
            tone(BUZZER_PIN, f);
            vTaskDelay(pdMS_TO_TICKS(14));
        }
    }
    noTone(BUZZER_PIN);
}

void drawNormal(const String& lastCmd, uint32_t seq, uint32_t alarms) {
    oled.clearDisplay();

    // Title bar
    oled.fillRect(0, 0, 128, 12, SSD1306_WHITE);
    oled.setTextColor(SSD1306_BLACK);
    oled.setTextSize(1);
    oled.setCursor(2, 2);
    oled.print("SENTINEL ADMIN");
    oled.setCursor(98, 2);
    oled.print(hmacReady ? "HMAC" : "ERR!");

    oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(0, 16);
    oled.print("Robot  : ");
    oled.print(robotLinkUp ? "LINKED" : "NO LINK");

    oled.setCursor(0, 26);
    oled.print("Gateway: ");
    oled.print(gatewayDetected ? "VERIFYING" : "NOT FOUND");

    oled.setCursor(0, 38);
    oled.print("Last: ");
    oled.setTextSize(1);
    oled.print(lastCmd);

    oled.setCursor(0, 48);
    oled.print("Seq ");
    oled.print(seq);
    if (seq > 0) oled.print("  SIGNED");

    oled.setCursor(0, 57);
    oled.print("Attacks blocked: ");
    oled.print(alarms);

    oled.display();
}

void drawAttack(const char* alarm, uint32_t total, bool inverted) {
    // alarm = "REASON|ip|seq"
    String a = alarm;
    int p1 = a.indexOf('|');
    int p2 = a.indexOf('|', p1 + 1);
    String reason = p1 > 0 ? a.substring(0, p1) : a;
    String ip = (p1 > 0 && p2 > p1) ? a.substring(p1 + 1, p2) : "";

    oled.clearDisplay();
    if (inverted) oled.fillRect(0, 0, 128, 64, SSD1306_WHITE);
    uint16_t fg = inverted ? SSD1306_BLACK : SSD1306_WHITE;
    oled.setTextColor(fg);

    oled.setTextSize(2);
    oled.setCursor(10, 2);
    oled.print("!ATTACK!");
    oled.setCursor(16, 20);
    oled.print("BLOCKED");

    oled.setTextSize(1);
    oled.setCursor(0, 40);
    oled.print(reason);
    oled.setCursor(0, 50);
    oled.print("from ");
    oled.print(ip.length() ? ip : "?");
    oled.setCursor(92, 50);
    oled.print("#");
    oled.print(total);

    oled.display();
}

void displayTask(void* parameter) {

    pinMode(BUZZER_PIN, OUTPUT);
    digitalWrite(BUZZER_PIN, LOW);

    // 1) Wire check: the OLED module has pull-up resistors from SDA/SCL to
    //    its VCC. With a weak pull-DOWN here, a pin reads HIGH only if the
    //    OLED is powered AND that data wire is really on this pin.
    pinMode(OLED_SDA, INPUT_PULLDOWN);
    pinMode(OLED_SCL, INPUT_PULLDOWN);
    delay(10);
    Serial.printf("[OLED] Wire check: D%d(SDA)=%s  D%d(SCL)=%s  (HIGH = OLED powered + wire on pin)\n",
                  OLED_SDA, digitalRead(OLED_SDA) ? "HIGH" : "low",
                  OLED_SCL, digitalRead(OLED_SCL) ? "HIGH" : "low");

    // 2) Find the OLED: expected pins first, then every other pin pair.
    //    (oled.begin() alone "succeeds" even with nothing connected.)
    auto probe = [](int sda, int scl) -> bool {
        Wire.begin(sda, scl, 100000);
        Wire.setTimeOut(20);
        Wire.beginTransmission(OLED_ADDR);
        bool ok = Wire.endTransmission() == 0;
        if (!ok) { Wire.end(); pinMode(sda, INPUT); pinMode(scl, INPUT); }
        return ok;
    };
    int sda = -1, scl = -1;
    if (probe(OLED_SDA, OLED_SCL)) {
        sda = OLED_SDA; scl = OLED_SCL;
    } else {
        const int CAND[] = {4, 5, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 26, 27, 32, 33};
        for (int a : CAND) {
            for (int b : CAND) {
                if (a == b || sda >= 0) continue;
                if (probe(a, b)) { sda = a; scl = b; }
            }
        }
    }

    if (sda < 0) {
        Serial.println("[OLED] NOT FOUND on any pin pair -> OLED has no power (check VCC/GND), or its wires are loose.");
        oledOk = false;
    } else {
        if (sda != OLED_SDA || scl != OLED_SCL)
            Serial.printf("[OLED] Found on DIFFERENT pins: SDA=GPIO%d SCL=GPIO%d (using these)\n", sda, scl);
        else
            Serial.printf("[OLED] Found at 0x%02X on SDA=GPIO%d SCL=GPIO%d\n", OLED_ADDR, sda, scl);
        oledOk = oled.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR);
    }

    if (!oledOk) {
        // keep running without a display
    } else {
        oled.clearDisplay();
        oled.setTextColor(SSD1306_WHITE);
        oled.setTextSize(2);
        oled.setCursor(4, 16);
        oled.print("SENTINEL");
        oled.setTextSize(1);
        oled.setCursor(22, 40);
        oled.print("Admin starting");
        oled.display();
        Serial.println("[OLED] Display ready.");
    }

    // Startup chirp (buzzer self-test: you should hear two short tones)
    Serial.printf("[BUZZER] Startup test on GPIO%d\n", BUZZER_PIN);
    beep(1800, 150);
    vTaskDelay(pdMS_TO_TICKS(80));
    beep(2400, 150);

    uint32_t seenAlarms = gatewayAlarmTotal;  // don't alarm on old counts
    uint32_t attackUntil = 0;
    char attackText[80] = "";
    uint32_t attackTotal = 0;
    bool flash = false;

    uint32_t lastOledRetry = millis();

    while (true) {

        // OLED missing: retry every 3 s on the expected pins, so a fixed
        // or reseated wire brings the screen up without a reboot.
        if (!oledOk && millis() - lastOledRetry > 3000) {
            lastOledRetry = millis();
            pinMode(OLED_SDA, INPUT_PULLDOWN);
            pinMode(OLED_SCL, INPUT_PULLDOWN);
            delay(5);
            int lvSda = digitalRead(OLED_SDA), lvScl = digitalRead(OLED_SCL);
            Wire.begin(OLED_SDA, OLED_SCL, 100000);
            Wire.setTimeOut(20);
            Wire.beginTransmission(OLED_ADDR);
            if (Wire.endTransmission() == 0 && oled.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR)) {
                oledOk = true;
                Serial.println("[OLED] Connected! Display is now on.");
            } else {
                Serial.printf("[OLED] Waiting for display... D%d=%s D%d=%s\n",
                              OLED_SDA, lvSda ? "HIGH" : "low",
                              OLED_SCL, lvScl ? "HIGH" : "low");
            }
        }

        uint32_t alarms = gatewayAlarmTotal;

        // New rejection reported by the gateway -> attack screen + beeps
        if (alarms > seenAlarms) {
            seenAlarms = alarms;
            portENTER_CRITICAL(&alarmMux);
            strlcpy(attackText, lastGatewayAlarm, sizeof(attackText));
            portEXIT_CRITICAL(&alarmMux);
            attackTotal = alarms;
            attackUntil = millis() + ATTACK_SCREEN_MS;
            if (oledOk) drawAttack(attackText, attackTotal, true);
            alarmBeeps();
        }
        if (alarms < seenAlarms) seenAlarms = alarms;   // gateway reset

        // Local demo (USB serial command "siren"): same screen + siren,
        // without needing the robot or an attacker. Not a real alarm.
        if (demoAlarmRequested) {
            demoAlarmRequested = false;
            strlcpy(attackText, "DEMO TEST|USB|0", sizeof(attackText));
            attackTotal = alarms;
            attackUntil = millis() + ATTACK_SCREEN_MS;
            if (oledOk) drawAttack(attackText, attackTotal, true);
            alarmBeeps();
        }

        if (oledOk) {
            if ((int32_t)(attackUntil - millis()) > 0) {
                flash = !flash;
                drawAttack(attackText, attackTotal, flash);
            } else {
                char cmd[64];
                portENTER_CRITICAL(&alarmMux);
                strlcpy(cmd, lastCmdJson, sizeof(cmd));
                portEXIT_CRITICAL(&alarmMux);
                drawNormal(commandLabel(cmd), lastSeqSent, alarms);
            }
        }

        vTaskDelay(pdMS_TO_TICKS(300));
    }
}

// ==========================================
// SETUP
// ==========================================

void setup() {

    // Workaround: USB power sags when the Wi-Fi radio starts and the
    // brownout detector resets the board in a loop. Disable the reset.
    // (Proper fix: better USB cable/port or external 5V supply.)
    WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);

    Serial.begin(115200);
    delay(1000);

    Serial.println();
    Serial.println("================================");
    Serial.println("     SENTINEL ADMIN ESP32");
    Serial.println("================================");

    WiFi.setSleep(false);
    WiFi.setAutoReconnect(true);

    // Enable simultaneous AP and STA modes
    WiFi.mode(WIFI_AP_STA);

    // Lower TX power = lower current peaks (enough for a few metres)
    WiFi.setTxPower(WIFI_POWER_11dBm);

    // Configure Admin ESP32 access point
    WiFi.softAPConfig(
        ADMIN_IP,
        ADMIN_GATEWAY,
        ADMIN_SUBNET
    );

    bool apStarted = WiFi.softAP(
        ADMIN_SSID,
        ADMIN_PASSWORD,
        1,
        false,
        4
    );

    if (apStarted) {
        Serial.println("[ADMIN AP] Started successfully.");
        Serial.print("[ADMIN AP] SSID: ");
        Serial.println(ADMIN_SSID);
        Serial.print("[ADMIN AP] IP: ");
        Serial.println(WiFi.softAPIP());
    } else {
        Serial.println("[ADMIN AP] Failed to start!");
    }

    // Connect to robot camera's Wi-Fi
    Serial.println("[ROBOT STA] Connecting to ELEGOO camera...");

    WiFi.begin(ROBOT_SSID, ROBOT_PASSWORD);

    unsigned long startTime = millis();

    while (
        WiFi.status() != WL_CONNECTED &&
        millis() - startTime < 20000
    ) {
        delay(500);
        Serial.print(".");
    }

    Serial.println();

    if (WiFi.status() == WL_CONNECTED) {

        Serial.println("[ROBOT STA] Connected successfully!");

        Serial.print("[ROBOT STA] Admin ESP32 station IP: ");
        Serial.println(WiFi.localIP());

        Serial.print("[ROBOT STA] Robot gateway: ");
        Serial.println(WiFi.gatewayIP());

        Serial.print("[ROBOT STA] Signal strength: ");
        Serial.print(WiFi.RSSI());
        Serial.println(" dBm");

    } else {

        Serial.println("[ROBOT STA] Connection failed.");
        Serial.println("[ROBOT STA] Admin AP remains available.");
    }

    // Start dashboard API
    apiServer.begin();

    Serial.println("[API] Server started on port 80.");

    // Start camera proxy server
    cameraServer.begin();

    Serial.println("[CAMERA] Proxy listening on port 8081.");

    // Command authentication: verify the HMAC implementation against
    // RFC 4231 before trusting it, then restore the sequence counter.
    hmacReady = hmacSelfTest();
    if (!hmacReady) {
        Serial.println("[HMAC] SELF-TEST FAILED - robot commands disabled!");
    }
    seqInit();

    // Robot command link (TCP 100 on the camera ESP32)
    robotQueue = xQueueCreate(1, ROBOT_MSG_MAX);

    xTaskCreatePinnedToCore(
        robotLinkTask,
        "RobotLink",
        6144,
        nullptr,
        2,
        nullptr,
        0
    );

    // Run camera proxy independently
    xTaskCreatePinnedToCore(
        cameraProxyTask,
        "CameraProxy",
        8192,
        nullptr,
        1,
        nullptr,
        1
    );

    // OLED + buzzer (own task so the I2C display never blocks commands)
    xTaskCreatePinnedToCore(
        displayTask,
        "Display",
        4096,
        nullptr,
        1,
        nullptr,
        1
    );

    Serial.println();
    Serial.println("================================");
    Serial.println("       SENTINEL READY");
    Serial.println("================================");
}

// ==========================================
// MAIN LOOP
// ==========================================

void loop() {

    handleAPI();

    // USB serial command "siren" -> demo the attack screen + siren
    static String serialLine;
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c == '\n') {
            serialLine.trim();
            if (serialLine == "siren") {
                demoAlarmRequested = true;
                Serial.println("[DEMO] Siren + attack screen test");
            }
            serialLine = "";
        } else if (c != '\r' && serialLine.length() < 32) {
            serialLine += c;
        }
    }

    delay(2);
}
