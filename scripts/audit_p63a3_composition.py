#!/usr/bin/env python3
"""P6.3a3 : visibilité et couleur prévues des 1 024 pixels du témoin naturel, sans lire l'écran.

Recharge l'état de P6.3a1, vérifie que la mémoire vidéo est celle de la capture, puis lit les
registres par l'accès direct : l'ancienne capture passait par le bus, qui ne rend pas les
registres en écriture seule. Usage : audit_p63a3_composition.py <sortie.json>.
"""
import ctypes as C
import hashlib
import json
import os
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROM = ROOT / "work/rom/Golden Sun (USA, Europe).gba"
STATE = ROOT / "work/step48_private/run1_map_start.state"
CAPTURE = ROOT / "work/P6.3a1_private"
PRIVATE = ROOT / "work/P6.3a3_private"
LIB = PRIVATE / "lib/mgba31.so"
FRAME, TARGET, WIDTH, HEIGHT = 7802, 14, 32, 32
SIZES = (((8, 8), (16, 16), (32, 32), (64, 64)), ((16, 8), (32, 8), (32, 16), (64, 32)),
         ((8, 16), (8, 32), (16, 32), (32, 64)))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rgb(word):
    return bytes(((word >> s & 31) << 3) | ((word >> s & 31) >> 2) for s in (0, 5, 10))


def registers(regions):
    """Registres bruts à l'image capturée, après contrôle que l'exécution est la même."""
    lib = C.CDLL(str(LIB))
    lib.start.argtypes = [C.c_char_p]
    assert lib.start(str(ROM).encode())
    try:
        state = STATE.read_bytes()
        assert lib.state_size() == len(state)
        assert lib.load((C.c_ubyte * len(state)).from_buffer_copy(state))
        lib.frames(2, 0)
        for name, address in (("vram", 0x06000000), ("oam", 0x07000000), ("palette", 0x05000000)):
            out = (C.c_ubyte * len(regions[name]))()
            lib.dump(address, len(out), out)
            assert bytes(out) == regions[name], f"{name} diffère de P6.3a1"
        return [lib.raw16(0x04000000 + at) & 0xFFFF for at in range(0, 0x56, 2)]
    finally:
        lib.stop()


def background(io, vram, number, x, y):
    control = io[4 + number]
    assert not control & 0x40, "mosaïque"
    wide, tall = 1 + (control >> 14 & 1), 1 + (control >> 15)
    x = (x + (io[8 + number * 2] & 511)) % (256 * wide)
    y = (y + (io[9 + number * 2] & 511)) % (256 * tall)
    block = (control >> 8 & 31) + x // 256 + y // 256 * wide
    cell = struct.unpack_from("<H", vram, block * 0x800 + (y % 256 // 8 * 32 + x % 256 // 8) * 2)[0]
    dx, dy = (7 - x % 8 if cell & 0x400 else x % 8), (7 - y % 8 if cell & 0x800 else y % 8)
    base = (control >> 2 & 3) * 0x4000
    if control & 0x80:
        at = base + (cell & 1023) * 64 + dy * 8 + dx
        return vram[at] if at < 0x10000 else 0
    at = base + (cell & 1023) * 32 + dy * 4 + dx // 2
    value = vram[at] >> dx % 2 * 4 & 15 if at < 0x10000 else 0
    return value + (cell >> 12) * 16 if value else 0


def sprite(oam, vram, entry, x, y):
    a0, a1, a2 = struct.unpack_from("<3H", oam, entry * 8)
    if a0 & 0x300 == 0x200 or a0 >> 14 == 3:
        return 0
    width, height = SIZES[a0 >> 14][a1 >> 14]
    dx, dy = (x - (a1 & 511)) & 511, (y - (a0 & 255)) & 255
    double = 2 if a0 & 0x300 == 0x300 else 1
    if dx >= width * double or dy >= height * double:
        return 0
    assert not a0 & 0x1C00, f"objet {entry} : mélange, fenêtre ou mosaïque dans le rectangle"
    if a0 & 0x100:
        pa, pb, pc, pd = (struct.unpack_from("<h", oam, (a1 >> 9 & 31) * 32 + n)[0] for n in (6, 14, 22, 30))
        cx, cy = dx - width * double // 2, dy - height * double // 2
        dx, dy = ((pa * cx + pb * cy) >> 8) + width // 2, ((pc * cx + pd * cy) >> 8) + height // 2
        if not (0 <= dx < width and 0 <= dy < height):
            return 0
    else:
        dx = width - 1 - dx if a1 & 0x1000 else dx
        dy = height - 1 - dy if a1 & 0x2000 else dy
    unit = 64 if a0 & 0x2000 else 32
    at = 0x10000 + (a2 & 1023) * 32 + (dy // 8 * (width // 8) + dx // 8) * unit
    if unit == 64:
        return vram[at + dy % 8 * 8 + dx % 8]
    value = vram[at + dy % 8 * 4 + dx % 8 // 2] >> dx % 2 * 4 & 15
    return value + (a2 >> 12) * 16 if value else 0


def main():
    capture = json.loads((ROOT / "work/P6.3a1_capture.json").read_text())
    regions = {name: (CAPTURE / f"{name}.bin").read_bytes() for name in ("vram", "oam", "palette")}
    assert all(sha(data) == capture["regions"][name]["sha256"] for name, data in regions.items())
    assert hashlib.sha1(ROM.read_bytes()).hexdigest() == capture["rom_sha1"]
    assert sha(STATE.read_bytes()) == capture["input_state_sha256"] and capture["capture_frame"] == FRAME
    model = (ROOT / "work/P6.3a2_private/obj_indices.bin").read_bytes()
    proof = json.loads((ROOT / "work/P6.3a2_obj_verification.json").read_text())
    assert sha(model) == proof["indices_sha256"]
    io, vram, oam = registers(regions), regions["vram"], regions["oam"]
    assert io[0] & 7 == 0 and not io[0] & 0xE080 and io[0] & 0x1040 == 0x1040, "mode 0, sans fenêtre, OBJ 1D"
    assert io[0x50 // 2] >> 6 & 3 == 0, "aucun effet global"
    colors = struct.unpack("<512H", regions["palette"])
    _, a1, _ = struct.unpack_from("<3H", oam, TARGET * 8)
    left, top = a1 & 511, oam[TARGET * 8]
    sources, prediction = [], bytearray()
    for y in range(top, top + HEIGHT):
        for x in range(left, left + WIDTH):
            best = (4, 0, "fond", colors[0])
            for number in range(3, -1, -1):
                if io[0] & 0x100 << number:
                    value, rank = background(io, vram, number, x, y), (io[4 + number] & 3, 2 + number)
                    if value and rank < best[:2] or value and best[0] == 4:
                        best = (*rank, f"BG{number}", colors[value])
            for entry in range(127, -1, -1):
                own = model[(y - top) * WIDTH + x - left] if entry == TARGET else None
                value = own if own is not None else sprite(oam, vram, entry, x, y)
                priority = oam[entry * 8 + 5] >> 2 & 3
                if value and (priority, 1) <= best[:2]:
                    best = (priority, 1, f"OAM{entry}", colors[256 + value])
            sources.append(best[2])
            prediction += rgb(best[3]) + b"\xff"
    outputs = {"prediction_rgba.bin": bytes(prediction), "sources.json": json.dumps(sources).encode(),
               "registers_raw.json": json.dumps(io).encode()}
    for name, data in outputs.items():
        with os.fdopen(os.open(PRIVATE / name, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "wb") as out:
            out.write(data)
    result = {"step": "P6.3a3", "rom_sha1": capture["rom_sha1"], "input_state_sha256": capture["input_state_sha256"],
              "capture_frame": FRAME, "rectangle": [left, top, WIDTH, HEIGHT], "framebuffer_read": False,
              "video_memory_equals_p63a1": True, "registers_raw": {hex(i * 2): hex(v) for i, v in enumerate(io)},
              "pixels_by_source": dict(sorted(Counter(sources).items())), "labels": len(sources),
              "rgba_bytes": len(prediction), "prediction_sha256": sha(prediction),
              "target_opaque_pixels": sum(bool(p) for p in model)}
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + "\n")
    print(result["pixels_by_source"], result["rectangle"], [result["registers_raw"][hex(a)] for a in range(0x10, 0x20, 2)])


if __name__ == "__main__":
    main()
