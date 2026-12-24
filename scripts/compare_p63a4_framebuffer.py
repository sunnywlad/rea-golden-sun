#!/usr/bin/env python3
"""P6.3a4 : prédiction de P6.3a3 contre l'écran capturé en P6.3a1. Usage : <script> <sortie.json>."""
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

WORK = Path(__file__).resolve().parents[1] / "work"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    capture = json.loads((WORK / "P6.3a1_capture.json").read_text())
    proof = json.loads((WORK / "P6.3a3_composition_verification.json").read_text())
    for name in ("rom_sha1", "input_state_sha256", "capture_frame"):
        assert capture[name] == proof[name], name
    prediction = (WORK / "P6.3a3_private/prediction_rgba.bin").read_bytes()
    assert sha(prediction) == proof["prediction_sha256"]
    screen = (WORK / "P6.3a1_private/framebuffer.bin").read_bytes()
    assert sha(screen) == capture["framebuffer"]["sha256"]
    sources = json.loads((WORK / "P6.3a3_private/sources.json").read_text())
    palette = struct.unpack("<512H", (WORK / "P6.3a1_private/palette.bin").read_bytes())
    model = (WORK / "P6.3a2_private/obj_indices.bin").read_bytes()
    left, top, width, height = proof["rectangle"]
    wrong, hidden = Counter(), 0
    for i in range(width * height):
        at = ((top + i // width) * 240 + left + i % width) * 4
        # Le quatrième octet de mGBA est une donnée interne, pas une transparence : alpha fixé à 255.
        seen = screen[at:at + 3] + b"\xff"
        wrong[sources[i]] += seen != prediction[i * 4:i * 4 + 4]
        if model[i]:  # témoin faux : le sprite entier dessiné devant tout
            word = palette[256 + model[i]]
            hidden += seen[:3] != bytes(((word >> s & 31) << 3) | ((word >> s & 31) >> 2) for s in (0, 5, 10))
    result = {"step": "P6.3a4", "rom_sha1": capture["rom_sha1"], "input_state_sha256": capture["input_state_sha256"],
              "capture_frame": capture["capture_frame"], "rectangle": proof["rectangle"],
              "compared_pixels": width * height, "compared_bytes": len(prediction), "mismatches": sum(wrong.values()),
              "mismatches_by_source": {k: v for k, v in wrong.items() if v}, "pixels_by_source": proof["pixels_by_source"],
              "control_sprite_in_front_mismatches": hidden, "framebuffer_sha256": sha(screen),
              "prediction_sha256": proof["prediction_sha256"]}
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + "\n")
    print({k: result[k] for k in ("compared_pixels", "mismatches", "mismatches_by_source", "control_sprite_in_front_mismatches")})


if __name__ == "__main__":
    main()
