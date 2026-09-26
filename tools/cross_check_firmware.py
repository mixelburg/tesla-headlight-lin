#!/usr/bin/env python3
"""Cross-check the firmware's LIN maths against the Python reference, no board needed.

It extracts `linParity()` and `linChecksum()` verbatim from the sketch, compiles them
with the host gcc, and compares them with `tools/lin_ref.py` on random frames. Any
mismatch means the firmware and the reference disagree — fix one before flashing.

Usage:  python3 tools/cross_check_firmware.py [frames]
Needs:  gcc (host), python3. Nothing else.
"""
import importlib.util
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKETCH = os.path.join(HERE, os.pardir, "firmware", "tesla_headlight_lin", "tesla_headlight_lin.ino")
REF = os.path.join(HERE, "lin_ref.py")


def load_reference():
    spec = importlib.util.spec_from_file_location("lin_ref", REF)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_harness(sketch_path: str, workdir: str = "/tmp") -> str:
    src = open(sketch_path, encoding="utf-8").read()
    par = re.search(r"uint8_t linParity\(uint8_t id\) \{.*?\n\}", src, re.S)
    cs = re.search(r"uint8_t linChecksum\(uint8_t pid, const uint8_t\* d, uint8_t len, bool enhanced\) \{.*?\n\}", src, re.S)
    if not par or not cs:
        sys.exit("не нашёл linParity()/linChecksum() в скетче — изменилось имя или сигнатура")
    c_path = os.path.join(workdir, "lin_harness.c")
    bin_path = os.path.join(workdir, "lin_harness")
    open(c_path, "w", encoding="utf-8").write(
        "#include <stdio.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <stdbool.h>\n"
        + par.group(0) + "\n" + cs.group(0) + """

int main(int argc, char** argv) {
  uint8_t id  = (uint8_t)strtol(argv[1], 0, 16);
  uint8_t len = (uint8_t)atoi(argv[2]);
  bool enh    = atoi(argv[3]) != 0;
  uint8_t d[8] = {0};
  for (int i = 0; i < len && i < 8; i++) d[i] = (uint8_t)strtol(argv[4 + i], 0, 16);
  uint8_t pid = linParity(id);
  printf("%02X %02X", pid, linChecksum(pid, d, len, enh));
  return 0;
}
""")
    r = subprocess.run(["gcc", "-O0", "-o", bin_path, c_path], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("gcc не собрал обёртку:\n" + r.stderr)
    return bin_path


def firmware_result(bin_path: str, fid: int, data: bytes, enhanced: bool):
    args = [bin_path, f"{fid:02X}", str(len(data)), "1" if enhanced else "0"] + [f"{b:02X}" for b in data]
    out = subprocess.run(args, capture_output=True, text=True).stdout.split()
    return int(out[0], 16), int(out[1], 16)


def main() -> int:
    frames = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    lin = load_reference()
    lin.selftest()
    bin_path = build_harness(SKETCH)
    random.seed(7)
    bad = 0
    for _ in range(frames):
        fid = random.randrange(0x40)
        data = bytes(random.randrange(256) for _ in range(random.choice([1, 2, 7, 8])))
        enhanced = random.choice([True, False])
        c_pid, c_cs = firmware_result(bin_path, fid, data, enhanced)
        pid = lin.protected_id(fid)
        py_cs = lin.checksum_enhanced(pid, data) if enhanced else lin.checksum_classic(data)
        if (c_pid, c_cs) != (pid, py_cs):
            bad += 1
            if bad <= 3:
                print(f"  РАСХОЖДЕНИЕ id=0x{fid:02X} enh={enhanced} data={data.hex()} "
                      f"прошивка=({c_pid:02X},{c_cs:02X}) эталон=({pid:02X},{py_cs:02X})")
    print(f"сверка прошивки с эталоном: {frames} случайных кадров, расхождений {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
