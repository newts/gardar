# gardar

Garmin Varia rear radar (eRTL615 / RTL515 family) → M5StickC Plus, over BLE, in CircuitPython.

- `code.py`: connects to the radar using the built-in `_bleio` module, subscribes to the radar
  service (`6A4E3200-…`), decodes the vehicle packets, and shows the nearest vehicle on the display
  as well as on the serial console.
- `cpput.py`: copies a file to a CircuitPython board that has no CIRCUITPY USB drive (the
  M5StickC Plus is an original ESP32 with a USB-serial chip). It writes the file over the raw REPL,
  hard-resets the board, and streams the serial output.

## Setup

```sh
# firmware (from circuitpython.org, board id m5stack_stick_c_plus)
esptool --chip esp32 -p /dev/ttyUSB0 erase_flash
esptool --chip esp32 -p /dev/ttyUSB0 -b 115200 write_flash -z 0x0 adafruit-circuitpython-m5stack_stick_c_plus-en_US-10.0.3.bin

# code
python3 cpput.py /dev/ttyUSB0 code.py --soft --watch 60   # --soft: reload without hard reset; radar reconnects without a power cycle
```

Flash at 115200. In testing, writes at 460800 failed without reporting an error.
Needs `esptool` and `pyserial`.

## Status (2026-12-02)

The radar side works. The board finds `eRTL615:02993`, connects, finds the radar service, and
subscribes to `6A4E3203-…`. All packets received so far were one byte long, meaning no vehicles.
Their low nibble is always `2` and the high nibble cycles (`C 1 5 A F 3 8 …`).

**CircuitPython crashes while receiving notifications:**

| Firmware | Display | Packets before failure | Failure |
|---|---|---|---|
| 10.3.2 | on  | 14 (~2 s), twice | Safe mode: "Hard fault: memory access or instruction error" |
| 10.3.2 | off | 41 (~10 s) | Safe mode: "Internal watchdog timer expired" |
| 9.2.9  | n/a | n/a | No `_bleio` in this board's 9.x build, so it can't run |
| 10.0.3 | on  | none (all services discovered) | `MemoryError('Nimble out of memory')` during service discovery, every connect |
| 10.0.3 | on  | **287+ (~75 s), no failure** | Works with `DUMP_ALL_SERVICES = False` (discover only the radar service) |

**Working setup:** CircuitPython **10.0.3** with `DUMP_ALL_SERVICES = False` (now the default).
NimBLE appears to run short of memory when all six of the radar's services are discovered.
Not yet tested: whether the same change fixes 10.3.2.

**Display and buzzer:** the screen shows the nearest distance, one lit slot per tracked
vehicle, and a speed bar that fills with the highest approach speed. The buzzer (G2,
`board.SPEAKER`) gives three pips when a vehicle comes closer than `BEEP_M` (8 m), and re-arms
once that vehicle is beyond `BEEP_RESET_M` (12 m) or drops off the radar.

The radar never reported a walking person closer than 6 m, which is why the beep is at 8 m
and not 5 m. Indoors the distances are unreliable: it reported 10–13 m in a room only
5–6 m long, probably from reflections. Test distances outdoors. With the threshold
temporarily at 12 m, the beep fired once per indoor approach as expected.
