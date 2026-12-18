// SENTINEL - ELEGOO ESP32-S3 camera module pin probe
//
// 1. Tries known ESP32-S3 camera pin maps; the correct one detects the
//    sensor over SCCB and captures a JPEG frame.
// 2. Finds the UART link to the Arduino UNO: sends the harmless STOP
//    command {"N":100} out of each candidate pin (9600 8N1) and watches
//    all other candidate pins for the UNO's reply, then confirms the
//    pair by reading the reply text.
//
// Results are printed on the USB serial port, and the summary repeats.

#include <Arduino.h>
#include "esp_camera.h"
#include "driver/gpio.h"

struct CamMap {
    const char* name;
    int pwdn, reset, xclk, sda, scl;
    int d7, d6, d5, d4, d3, d2, d1, d0;   // Y9..Y2
    int vsync, href, pclk;
};

// From arduino-esp32 CameraWebServer/camera_pins.h (ESP32-S3 boards)
const CamMap MAPS[] = {
    {"ESP32S3_EYE / Freenove S3 CAM", -1, -1, 15, 4, 5,
        16, 17, 18, 12, 10, 8, 9, 11,   6, 7, 13},
    {"ESP32S3_CAM_LCD",               -1, -1, 40, 17, 18,
        39, 41, 42, 12, 3, 14, 47, 13,  21, 38, 11},
    {"XIAO_ESP32S3",                  -1, -1, 10, 40, 39,
        48, 11, 12, 14, 16, 18, 17, 15, 38, 47, 13},
    {"M5STACK_CAMS3_UNIT",            -1, 21, 11, 17, 41,
        13, 4, 10, 5, 7, 16, 15, 6,     42, 18, 12},
    {"DFRobot FireBeetle2/Romeo S3",  -1, -1, 45, 1, 2,
        48, 46, 8, 7, 4, 41, 40, 39,    6, 42, 5},
};
const int NUM_MAPS = sizeof(MAPS) / sizeof(MAPS[0]);

int foundMap = -1;
uint16_t foundPid = 0;
size_t foundFrameLen = 0;

int uartTx = -1, uartRx = -1;
String uartReply = "";

// Usable GPIOs on an ESP32-S3 with octal PSRAM (33-37 taken by PSRAM,
// 26-32 by flash, 19/20 by native USB). GPIO0 (boot button) excluded.
const int CANDIDATES[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                          15, 16, 17, 18, 21, 38, 39, 40, 41, 42, 43, 44,
                          45, 46, 47, 48};
const int NUM_CANDIDATES = sizeof(CANDIDATES) / sizeof(CANDIDATES[0]);

bool pinUsedByCamera(int pin) {
    if (foundMap < 0) return false;
    const CamMap& m = MAPS[foundMap];
    int pins[] = {m.pwdn, m.reset, m.xclk, m.sda, m.scl, m.d7, m.d6, m.d5,
                  m.d4, m.d3, m.d2, m.d1, m.d0, m.vsync, m.href, m.pclk};
    for (int p : pins) if (p == pin) return true;
    return false;
}

bool tryCamera(const CamMap& m) {
    camera_config_t c = {};
    c.pin_pwdn = m.pwdn;   c.pin_reset = m.reset; c.pin_xclk = m.xclk;
    c.pin_sccb_sda = m.sda; c.pin_sccb_scl = m.scl;
    c.pin_d7 = m.d7; c.pin_d6 = m.d6; c.pin_d5 = m.d5; c.pin_d4 = m.d4;
    c.pin_d3 = m.d3; c.pin_d2 = m.d2; c.pin_d1 = m.d1; c.pin_d0 = m.d0;
    c.pin_vsync = m.vsync; c.pin_href = m.href; c.pin_pclk = m.pclk;
    c.xclk_freq_hz = 20000000;
    c.ledc_timer = LEDC_TIMER_0;
    c.ledc_channel = LEDC_CHANNEL_0;
    c.pixel_format = PIXFORMAT_JPEG;
    c.frame_size = FRAMESIZE_QVGA;
    c.jpeg_quality = 12;
    c.fb_count = 1;
    c.fb_location = CAMERA_FB_IN_PSRAM;
    c.grab_mode = CAMERA_GRAB_LATEST;

    Serial.printf("[CAM] Trying %-30s ... ", m.name);
    esp_err_t err = esp_camera_init(&c);
    if (err != ESP_OK) {
        Serial.printf("no (0x%x)\n", err);
        esp_camera_deinit();
        return false;
    }

    sensor_t* s = esp_camera_sensor_get();
    uint16_t pid = s ? s->id.PID : 0;

    camera_fb_t* fb = nullptr;
    for (int i = 0; i < 5 && !fb; i++) fb = esp_camera_fb_get();
    size_t len = fb ? fb->len : 0;
    if (fb) esp_camera_fb_return(fb);

    Serial.printf("SENSOR FOUND (PID 0x%04x), frame %u bytes\n", pid, len);
    foundPid = pid;
    foundFrameLen = len;
    esp_camera_deinit();
    return len > 0;
}

// Send STOP on txPin and watch all other candidate pins for edges.
// Returns the pin with the most edges (likely the UNO's TX -> our RX).
int listenForReply(int txPin, int* edgesOut) {
    int levels[NUM_CANDIDATES];
    int edges[NUM_CANDIDATES] = {0};

    for (int i = 0; i < NUM_CANDIDATES; i++) {
        int p = CANDIDATES[i];
        if (p == txPin || pinUsedByCamera(p)) { levels[i] = -1; continue; }
        pinMode(p, INPUT_PULLUP);
    }
    delay(5);
    for (int i = 0; i < NUM_CANDIDATES; i++) {
        if (levels[i] != -1) levels[i] = gpio_get_level((gpio_num_t)CANDIDATES[i]);
    }

    Serial1.begin(9600, SERIAL_8N1, -1, txPin);
    delay(10);
    Serial1.print("{\"N\":100}");
    Serial1.flush();

    uint32_t start = millis();
    while (millis() - start < 300) {
        for (int i = 0; i < NUM_CANDIDATES; i++) {
            if (levels[i] < 0) continue;
            int v = gpio_get_level((gpio_num_t)CANDIDATES[i]);
            if (v != levels[i]) { edges[i]++; levels[i] = v; }
        }
    }
    Serial1.end();
    pinMode(txPin, INPUT);

    int best = -1, bestEdges = 0;
    for (int i = 0; i < NUM_CANDIDATES; i++) {
        if (edges[i] > bestEdges) { bestEdges = edges[i]; best = CANDIDATES[i]; }
    }
    *edgesOut = bestEdges;
    return best;
}

String confirmPair(int tx, int rx) {
    Serial1.begin(9600, SERIAL_8N1, rx, tx);
    delay(20);
    while (Serial1.available()) Serial1.read();
    Serial1.print("{\"N\":100}");
    String reply;
    uint32_t start = millis();
    while (millis() - start < 400) {
        while (Serial1.available()) reply += (char)Serial1.read();
    }
    Serial1.end();
    return reply;
}

void printSummary() {
    Serial.println();
    Serial.println("========== PROBE SUMMARY ==========");
    if (foundMap >= 0) {
        const CamMap& m = MAPS[foundMap];
        Serial.printf("CAMERA: %s  (sensor PID 0x%04x, frame %u B)\n",
                      m.name, foundPid, foundFrameLen);
        Serial.printf("  xclk=%d sda=%d scl=%d d7..d0=%d,%d,%d,%d,%d,%d,%d,%d "
                      "vsync=%d href=%d pclk=%d pwdn=%d reset=%d\n",
                      m.xclk, m.sda, m.scl, m.d7, m.d6, m.d5, m.d4, m.d3,
                      m.d2, m.d1, m.d0, m.vsync, m.href, m.pclk, m.pwdn, m.reset);
    } else {
        Serial.println("CAMERA: no known pin map worked");
    }
    if (uartTx >= 0) {
        Serial.printf("UNO UART: S3 TX=GPIO%d  S3 RX=GPIO%d  9600 8N1  reply=\"%s\"\n",
                      uartTx, uartRx, uartReply.c_str());
    } else {
        Serial.println("UNO UART: not found (is the module plugged into the robot, "
                       "robot powered, shield switch on 'Cam'?)");
    }
    Serial.println("===================================");
}

void setup() {
    Serial.begin(115200);
    delay(4000);   // give the USB serial time to come up

    Serial.println();
    Serial.println("SENTINEL ESP32-S3 PIN PROBE");
    Serial.printf("PSRAM: %u bytes\n", ESP.getPsramSize());

    // ---------- camera ----------
    for (int i = 0; i < NUM_MAPS; i++) {
        if (tryCamera(MAPS[i])) { foundMap = i; break; }
    }

    // ---------- UART ----------
    Serial.println("[UART] Scanning for the UNO link (sending STOP only)...");
    for (int i = 0; i < NUM_CANDIDATES && uartTx < 0; i++) {
        int tx = CANDIDATES[i];
        if (pinUsedByCamera(tx)) continue;
        int edges = 0;
        int rx = listenForReply(tx, &edges);
        if (rx >= 0 && edges >= 8) {
            Serial.printf("[UART] TX=%d -> activity on GPIO%d (%d edges), confirming...\n",
                          tx, rx, edges);
            String reply = confirmPair(tx, rx);
            Serial.printf("[UART]   reply: \"%s\"\n", reply.c_str());
            if (reply.indexOf('}') >= 0) {
                uartTx = tx; uartRx = rx; uartReply = reply;
            }
        }
    }

    printSummary();
}

void loop() {
    delay(5000);
    printSummary();
}
