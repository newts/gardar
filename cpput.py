#!/usr/bin/env python3
"""Copy a file to a CircuitPython board's filesystem over the raw REPL, then
soft-reset and stream serial output.  usage: cpput.py PORT LOCAL [REMOTE] [--watch SECONDS]"""
import sys, time, serial

def read_until(s, marker, timeout=10):
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        buf += s.read(s.in_waiting or 1)
        if buf.endswith(marker) or marker in buf:
            return buf
    raise TimeoutError("waiting for %r, got: %r" % (marker, buf[-300:]))

def raw_exec(s, code):
    s.write(code.encode() + b"\x04")
    out = read_until(s, b"\x04>", 30)
    # raw REPL reply: OK<stdout>\x04<stderr>\x04>
    body = out.split(b"OK", 1)[-1]
    stdout, stderr = (body.split(b"\x04") + [b"", b""])[:2]
    if stderr.strip():
        raise RuntimeError(stderr.decode(errors="replace"))
    return stdout

def main():
    args = sys.argv[1:]
    watch = 30
    soft = "--soft" in args
    if soft:
        args.remove("--soft")
    if "--watch" in args:
        i = args.index("--watch"); watch = float(args[i + 1]); del args[i:i + 2]
    port, local = args[0], args[1]
    remote = args[2] if len(args) > 2 else "/code.py"
    data = open(local, "rb").read()

    s = serial.Serial()
    s.port, s.baudrate, s.timeout = port, 115200, 0.1
    s.dtr = False; s.rts = False          # don't yank EN/GPIO0 on open
    s.open()
    time.sleep(0.5)
    for _ in range(4):                     # stop the running code.py
        s.write(b"\r\x03"); time.sleep(0.15)
    s.write(b"\r\x01")                     # enter raw REPL
    read_until(s, b"raw REPL; CTRL-B to exit\r\n>", 10)
    s.reset_input_buffer()

    # CIRCUITPY is read-only to code unless USB doesn't own it; on boards
    # without native USB the REPL can write.  Try remount just in case.
    raw_exec(s, "import storage\ntry:\n storage.remount('/', readonly=False)\nexcept Exception:\n pass")
    raw_exec(s, "f=open(%r,'wb')" % remote)
    for i in range(0, len(data), 256):
        raw_exec(s, "f.write(%r)" % data[i:i + 256])
    raw_exec(s, "f.close()")
    size = raw_exec(s, "import os;print(os.stat(%r)[6])" % remote).strip()
    print("wrote %s -> %s : %s bytes on board (local %d)" % (local, remote, size.decode(), len(data)))
    if int(size) != len(data):
        sys.exit("size mismatch!")

    s.write(b"\x02")                       # leave raw REPL
    time.sleep(0.2)
    if soft:
        print("---- soft reload, serial output for %gs ----" % watch)
        s.write(b"\x04")                   # Ctrl-D in the normal REPL: reload code.py
    else:
        print("---- hard reset, serial output for %gs ----" % watch)
        s.rts = True; time.sleep(0.1); s.rts = False   # EN low pulse (ESP32 auto-reset circuit)
    end = time.time() + watch
    while time.time() < end:
        chunk = s.read(s.in_waiting or 1)
        if chunk:
            sys.stdout.write(chunk.decode(errors="replace")); sys.stdout.flush()
    print("\n---- end ----")

if __name__ == "__main__":
    main()
