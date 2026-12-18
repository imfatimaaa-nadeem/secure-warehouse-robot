#pragma once
// Copy this file to wifi_config.h and fill in your own values.
// wifi_config.h is git-ignored.

// Network this test device creates (your laptop joins it)
const char* AP_SSID = "SENTINEL-ATTACKER";
const char* AP_PASSWORD = "change-me-please";      // WPA2: 8 characters or more

// The robot network under test
const char* ROBOT_SSID = "ELEGOO-XXXXXXXXXXXX";
const char* ROBOT_PASSWORD = "";
