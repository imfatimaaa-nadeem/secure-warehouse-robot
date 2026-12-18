# Secure Warehouse Robot

A warehouse robot that only moves when a command is signed by its operator. It is built on the ELEGOO Smart Robot Car V4. The stock car obeys any device that joins its Wi-Fi; this one checks an HMAC-SHA256 signature and a sequence number on every command before the motors see it.

In testing, all 5 attacks from a separate ESP32 on the robot's own Wi-Fi were blocked, and the verifier passed 11 of 11 bench cases. See [docs/test-results.md](docs/test-results.md).

## Demo

![The robot drives on signed commands, then blocks an attack](demo/demo.gif)

[Watch the full 2-minute demo](demo/full-demo.mp4): the dashboard, driving, the live camera, the signed command log and the attacks. Both videos are edited from several recordings and have no sound.

![An OLED showing a blocked attack](docs/images/alarm.jpg)

## How it works

![System architecture](docs/images/architecture.png)

| Part | Hardware | Job |
|---|---|---|
| `admin/` | ESP32 | Signs commands, serves the API for the dashboard, relays the camera, shows alarms on an OLED and buzzer |
| `gateway/` | ESP32-S3 with OV5640 camera (the car's camera module) | Verifies each command, forwards good ones to the UNO over UART, streams video |
| `attacker/` | ESP32 | Test device that knows the Wi-Fi but not the key, and runs the five attacks |
| Motion controller | Arduino UNO | Drives the car with ELEGOO's own firmware, unchanged and not included here |

Each command is one line:

```
SEN1|<sequence>|<command JSON>|<HMAC-SHA256 as 64 hex characters>
```

![Frame format](docs/images/frame.png)

![A signed command and three rejected attacks](docs/images/sequence.png)

The gateway checks, in this order:

1. The frame has the right version, fields and lengths.
2. The HMAC matches, using a constant-time comparison.
3. The sequence number is higher than the last accepted one. It is saved in flash, so old frames still fail after a reboot.
4. The payload is a single flat JSON command.

A frame that fails any check is dropped and raises an alarm. The gateway tests its HMAC code against RFC 4231 vectors at boot and does not start if that fails.

Driving is hold-to-move: the Admin stops the robot if the dashboard goes quiet for 1 second. The gateway drops clients that are silent for 5 seconds, and stops the robot when the controller disconnects.

## Attack tests

| Attack | Verdict |
|---|---|
| Unsigned command | `UNSIGNED` |
| Signed with the wrong key | `BAD_SIGNATURE` |
| Forged signature | `BAD_SIGNATURE` |
| Real frame with the command changed | `BAD_SIGNATURE` |
| Real frame sent again | `REPLAY` |

![Attack console](docs/images/attack-console.png)
![Admin dashboard after an attack](docs/images/admin-dashboard.png)

## Set it up

You need [PlatformIO](https://platformio.org/), Python 3, the ELEGOO car with the ESP32-S3 camera module, and one ESP32 board (two to run the attacks).

Admin wiring: SSD1306 OLED on SDA GPIO21 and SCL GPIO22, passive buzzer on GPIO25.

![Admin ESP32 with OLED and buzzer](docs/images/admin-hardware.jpg)

1. Back up the camera module's factory firmware with `esptool`. Flashing the gateway replaces it.
2. Create the shared key. This writes `sentinel_secret.h` into `admin/` and `gateway/`:

   ```
   python tools/generate_key.py
   ```

3. Flash the gateway and read its Wi-Fi name from the serial monitor:

   ```
   pio run -d gateway -t upload
   pio device monitor -d gateway
   ```

4. In `admin/include/`, copy `wifi_config.example.h` to `wifi_config.h`, then fill in the robot's Wi-Fi name and a password of your own. Do the same in `attacker/include/` if you are using it.
5. Flash the admin: `pio run -d admin -t upload`. For the attacker: `pio run -d attacker -t upload`.
6. Join the Admin's Wi-Fi and open `admin/dashboard/index.html` in a browser.

The UART pins in `gateway/src/main.cpp` match the module this was built on. If yours differ, `tools/pin_probe` finds them.

To run the bench test, connect the gateway over USB:

```
pip install pyserial
python tools/gateway_bench_test.py COM8
```

## Limitations

- Commands are signed but not encrypted, so someone nearby can read them.
- Signatures do not stop Wi-Fi jamming. The robot stops when valid commands stop arriving.
- Anyone holding the board can read the key from its flash.
- Both devices share one key, and there is no key rotation.
- The robot's own Wi-Fi is left open, as it is from the factory.

Run the attack tool only against your own robot.

## Credits

Built for the Embedded Systems course at the University of Sharjah. The car, its UNO firmware and the JSON command format are by ELEGOO.
