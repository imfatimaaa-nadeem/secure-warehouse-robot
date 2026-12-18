"""
SENTINEL - gateway bench test (over the camera ESP32's USB serial)

Feeds test frames into the gateway's USB test input, which runs the exact
same verification as Wi-Fi clients, and checks each verdict.

Usage:  python gateway_bench_test.py COM8
Only STOP ({"N":100}) is ever used as an accepted command.
"""

import hashlib
import hmac
import re
import sys
import time
from pathlib import Path

import serial

PORT = sys.argv[1] if len(sys.argv) > 1 else "COM8"
HEADER = Path(__file__).resolve().parent.parent / "gateway" / "include" / "sentinel_secret.h"

key = bytes(int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]{2})", HEADER.read_text().split("{", 1)[1]))
assert len(key) == 32, "could not read the 32-byte key"

STOP = '{"N":100}'


def frame(seq, json=STOP, k=key, version="SEN1"):
    signed = f"{version}|{seq}|{json}"
    mac = hmac.new(k, signed.encode(), hashlib.sha256).hexdigest()
    return f"{signed}|{mac}\n"


s = serial.Serial()
s.port, s.baudrate, s.timeout = PORT, 115200, 0.1
s.dtr = False
s.rts = False          # do not reset the board when opening the port
s.open()

# If the board rebooted anyway, wait until the gateway reports ready.
boot = b""
end = time.time() + 8
while time.time() < end:
    boot += s.read(512)
    if b"[STATUS]" in boot or b"Ready" in boot:
        break
time.sleep(1.0)
s.reset_input_buffer()

VERDICT = re.compile(r"\[GATEWAY\] ACCEPTED|\[ALARM\] #\d+ \w+")


def send(data, wait=2.0):
    s.write(data.encode())
    out = ""
    end = time.time() + wait
    while time.time() < end:
        out += s.read(512).decode(errors="replace")
        if VERDICT.search(out):
            time.sleep(0.05)
            out += s.read(512).decode(errors="replace")
            break
    return out


# Continue just above the gateway's last accepted sequence number (from
# its [STATUS] line), so the test never pushes the counter far ahead of
# the Admin ESP32 - otherwise the Admin's real commands would be
# rejected as replays afterwards.
status = ""
end = time.time() + 12
while time.time() < end:
    status += s.read(512).decode(errors="replace")
    m = re.search(r"last seq (\d+)", status)
    if m:
        break
if not m:
    sys.exit("Could not read the gateway's last sequence number ([STATUS] line).")
base = int(m.group(1)) + 2          # base-1 is used for the "older seq" test
s.reset_input_buffer()
good = frame(base)

tamper_src = frame(base + 1, '{"N":3,"D1":3,"D2":120}')
tampered = tamper_src.replace('"D2":120', '"D2":250')      # attacker edits speed

tests = [
    ("Valid signed STOP (Admin)",              good,                                   "ACCEPTED"),
    ("Replay of the same frame",               good,                                   "REPLAY"),
    ("Plain ELEGOO command, no signature",     '{"N":3,"D1":3,"D2":200}',              "UNSIGNED"),
    ("Signed with the WRONG key (attacker)",   frame(base + 2, k=b"attacker-guess"),  "BAD_SIGNATURE"),
    ("Valid frame, payload tampered",          tampered,                               "BAD_SIGNATURE"),
    ("Fake MAC (all zeros)",                   f"SEN1|{base+2}|{STOP}|{'0'*64}\n",     "BAD_SIGNATURE"),
    ("Older sequence number",                  frame(base - 1),                        "REPLAY"),
    ("Garbage line",                           "hello robot\n",                        "MALFORMED"),
    ("Wrong protocol version",                 frame(base + 2, version="SEN0"),       "MALFORMED"),
    ("Signed but two JSON objects",            frame(base + 2, STOP + STOP),          "BAD_PAYLOAD"),
    ("Valid signed STOP, next seq",            frame(base + 1),                       "ACCEPTED"),
]

passed = 0
print(f"Gateway bench test on {PORT} (base seq {base})\n")
for name, data, expect in tests:
    out = send(data)
    ok = expect in out
    passed += ok
    verdict = "ACCEPTED" if "ACCEPTED" in out else (re.search(r"\[ALARM\] #\d+ (\w+)", out) or [None, "no response"])[1]
    print(f"  {'PASS' if ok else 'FAIL'}  {name:<42} expected {expect:<14} got {verdict}")

print(f"\n{passed}/{len(tests)} passed")
s.close()
sys.exit(0 if passed == len(tests) else 1)
