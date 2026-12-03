#!/usr/bin/env python3
"""Run a snippet on a CircuitPython board over the raw REPL and print its output,
then soft-reload so code.py runs again.  usage: cpexec.py PORT 'python code'"""
import sys, time, serial

def read_until(s, marker, timeout=10):
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        buf += s.read(s.in_waiting or 1)
        if marker in buf:
            return buf
    raise TimeoutError("waiting for %r, got: %r" % (marker, buf[-300:]))

port, code = sys.argv[1], sys.argv[2]
s = serial.Serial()
s.port, s.baudrate, s.timeout = port, 115200, 0.1
s.dtr = False; s.rts = False
s.open()
for _ in range(4):
    s.write(b"\r\x03"); time.sleep(0.15)
s.write(b"\r\x01")
read_until(s, b"raw REPL; CTRL-B to exit\r\n>")
s.reset_input_buffer()
s.write(code.encode() + b"\x04")
out = read_until(s, b"\x04>", 30).split(b"OK", 1)[-1]
stdout, stderr = (out.split(b"\x04") + [b"", b""])[:2]
sys.stdout.write(stdout.decode(errors="replace"))
if stderr.strip():
    sys.stdout.write("STDERR: " + stderr.decode(errors="replace"))
s.write(b"\x02"); time.sleep(0.1); s.write(b"\x04")   # normal REPL, soft reload
