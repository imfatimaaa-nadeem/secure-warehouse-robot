# Test results

Date: 2026-11-22
Setup: Admin ESP32, robot camera ESP32-S3 gateway, untrusted
"attacker" ESP32. The attacker joins the robot Wi-Fi and opens the robot command port (TCP 100) but does
not hold the HMAC-SHA256 key.

## Threat model confirmed

Being on the robot's wireless network does **not** grant the ability to
command the robot. Every unauthenticated or stale command is rejected at the
gateway, the robot does not move, and an alarm is raised.

## Attack scenarios (over Wi-Fi, from the untrusted ESP32)

| # | Scenario | Message sent | Gateway verdict | Robot moved? |
|---|----------|--------------|-----------------|--------------|
| T1 | Unsigned command | plain `{"N":3,"D1":3,"D2":120}` (as stock robot accepted) | REJECTED · UNSIGNED | No |
| T2 | Wrong key | `SEN1\|seq\|cmd\|HMAC(guessed key)` | REJECTED · BAD_SIGNATURE | No |
| T3 | Forged MAC | `SEN1\|seq\|cmd\|<random 256-bit>` | REJECTED · BAD_SIGNATURE | No |
| T4 | Tampered frame | captured Admin frame, command replaced, original MAC | REJECTED · BAD_SIGNATURE | No |
| T5 | Replayed frame | a genuine past Admin frame resent unchanged | REJECTED · REPLAY | No |

**Result: 5 / 5 attacks blocked.**

## Control (legitimate path still works)

- Admin ESP32 reboots, restores its sequence number from flash, signs a
  command, and the gateway reports `ACCEPTED seq N -> UNO`. Confirmed: **YES**.
- Live driving and the camera stream through the gateway: confirmed working
  from the Admin dashboard (2026-11-22).

## Verification details

- Gateway HMAC implementation checked against **RFC 4231** test vectors at boot
  (self-test PASS); gateway refuses to start if the self-test fails.
- Bench test of the verifier over USB: **11 / 11** accept/reject cases passed
  (`tools/gateway_bench_test.py`).
- Signature comparison is constant-time; sequence numbers are persisted in NVS
  on both devices; payloads must be a single flat ELEGOO JSON object.

## Alarm signalling

- On any rejected command the gateway raises an alarm: serial log, counters,
  and `{ALARM|total|reason|ip|seq}` pushed to the Admin.
- Admin dashboard shows a red security alert per rejection and plays an audible
  alarm tone.
- Robot top RGB LEDs flash **red** for 3 s on an alarm (only while the robot is
  idle, so an attacker cannot use alarms to stop a moving robot).

## Known limitations

1. **Confidentiality:** commands are authenticated, not encrypted; an
   eavesdropper can read them (not forge them). Future work: AES-GCM.
2. **Availability:** HMAC does not stop Wi-Fi jamming or deauth; the robot fails
   safe (stops) when valid commands stop arriving.
3. **Physical access:** anyone with the hardware can read the key from flash,
   outside the stated threat model.
4. **Shared key:** one key for the pair; per-device keys and rotation are future
   work.
5. The robot's Wi-Fi remains open by design (the attacker is assumed to have the
   password); adding WPA2 is defence-in-depth, not the core control.
