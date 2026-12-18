#pragma once
// Copy this file to wifi_config.h and fill in your own values.
// wifi_config.h is git-ignored.

// Network the Admin ESP32 creates (your laptop joins it)
const char* ADMIN_SSID = "SENTINEL-ADMIN";
const char* ADMIN_PASSWORD = "change-me-please";   // WPA2: 8 characters or more

// Network the robot gateway creates: "ELEGOO-" + the board's chip ID.
// The gateway prints it on its serial port at boot.
const char* ROBOT_SSID = "ELEGOO-XXXXXXXXXXXX";
const char* ROBOT_PASSWORD = "";
