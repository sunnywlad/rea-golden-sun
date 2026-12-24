#!/usr/bin/env python3
"""P0.3e : atteste, ligne par ligne, les quatre preuves de chaque branche sur son témoin.

1. octets de la ROM : images de la preuve de pixels redécodées d'ici, empreintes égales à celles publiées ;
2. pixels : zéro écart, témoin faux détecté, palette OBJ égale à la ROM ;
3. exécution : chaque fonction citée est appelée pour ce témoin (work/P0.3e_functions_by_witness.json) ;
4. ancrage : chaque adresse citée est annotée dans la copie Ghidra.

Une preuve absente ou discordante laisse la ligne « ouverte » et le code de sortie vaut 1.
Usage : uv run --offline --no-project --with unicorn==2.1.4 python -B <script> <sortie.json>.
"""
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parents[1]
# la version de P0.3b du décompresseur accepte les images de plus de 1 024 octets
sys.path.insert(0, str(ROOT / "work/P0.3b_private/scripts"))
from audit_p63a2_obj import draw_identity, unpack_frame

sys.path.pop(0)
from audit_sprite_decode import draw_model
from audit_sprite_upload import tile_model
WORK = ROOT / "work"
ROM = (WORK / "rom/Golden Sun (USA, Europe).gba").read_bytes()
ROM_SHA1 = hashlib.sha1(ROM).hexdigest()
BASE, META, PALETTE = 0x08000000, 0x185024, slice(0x779C, 0x795C)
NUMBERS, RESOURCES = 0x13054, 0x320000  # table (ressource, sprite) et table des adresses, sprites sans frames
SHADOW_TILE = 0x08012F20
LIMITS = {"scale!=0x100": "limite acceptée le 2026-12-24 (carte s8-7) : échelle, rotation et ajustement ±32 non prouvés"}
# preuves refaites en P0.3e : elles publient la frame, l'empreinte du modèle et la palette chargée
REDONE = {"P0.3b_pixels_verification.json": "P0.3e_drawkinds_verification.json",
          "P0.3c_pixels_verification.json": "P0.3e_opcodes_verification.json",
          "P0.3d_pixels_verification.json": "P0.3e_shadow_verification.json",
          "step_p44_shadow_verification.json": "P0.3e_shadow_verification.json",
          "P4.3b_pixels_verification.json": "P0.3e_layers4_verification.json",
          "P4.3b_pixels_2couches_verification.json": "P0.3e_layers2_verification.json",
          "P2.3a2_pixels_verification.json": "P0.3e_spr028_verification.json"}
# preuves (exécution, pixels) propres à chaque branche ; « kind=* » vaut pour les autres valeurs du même type.
# Une matrice qui renvoie à la preuve d'une autre branche laisse la ligne ouverte.
SHAPES, TIMELINE = "step_p41_shapes_verification.json", "step_p25_timeline_verification.json"
EXPECTED = {"codec=1": ("step_p21_codec1_verification.json",) * 2,
            "codec3_raw": (SHAPES,) * 2,
            "codec3_compressed": ("step_p22_codec3_verification.json",) * 2,
            "codec=autre (hors 1 et 3)": ("step_p23_codec_other_verification.json", "P2.3a2_pixels_verification.json"),
            "drawKind=*": ("step_p24_drawkinds_verification.json", "P0.3b_pixels_verification.json"),
            "forme=*": (SHAPES,) * 2,
            "frames=null": ("step_p26_frames_null_verification.json", "P0.3b_pixels_verification.json"),
            "opcode=*": (TIMELINE, "P0.3c_pixels_verification.json"),
            "layers=1": (SHAPES,) * 2,
            "layers=2": ("P4.3b_pixels_2couches_verification.json",) * 2,
            "layers=3": ("step_p43a_layers_verification.json",) * 2,
            "layers=4": ("P4.3b_pixels_verification.json",) * 2,
            "shadow=on": ("step_p44_shadow_verification.json",) * 2,
            "shadow=off": ("P0.3d_pixels_verification.json",) * 2,
            "draw_mode=*": ("step_p31_modes_verification.json",) * 2,
            "draw_mode=12": ("step_p32_mode12_verification.json",) * 2}


# empreinte de chaque preuve relue ; une preuve refaite demande une nouvelle relecture, puis sa nouvelle empreinte
PROOF_SHA256 = {
    "P0.3b_pixels_verification.json": "3ab658d10326e6636e6d4e3e23f4b40f59f13cea17b969dd4f0bca0e0e3ce39a",
    "P0.3c_pixels_verification.json": "c23b4b7e9d951147afea31f35dce2e9ae8ef768e3d7aed1207cbfbcb4b30308a",
    "P0.3d_pixels_verification.json": "5f0dfa38f7aea71aba4dcb3c13f9de14208235383e4716de99204f1a328776f0",
    "P0.3e_drawkinds_verification.json": "748ff807bbadc419532dd3f2e3bffaf24eb07b13b6a2c9a35578695d16ef6702",
    "P0.3e_functions_by_witness.json": "000c839ebad921832a61c84c762fcd35d3e33f2fd394357da993bcef450a88c3",
    "P0.3e_layers2_verification.json": "3df5c3567afefff54faacdbacbd87970a6314a805b8a32b6560f5c4a09fafe68",
    "P0.3e_layers4_verification.json": "06c72af6be8ea8fb2588d381f215161041da680e51b340c6cc1578bda976dd3a",
    "P0.3e_opcodes_verification.json": "bc306f7162e3a40b1ece7b6685b918fd182f81b655005c591bf4e530f7b47d30",
    "P0.3e_shadow_verification.json": "f51b665e830a5f3996c6c1b2d54f54369133d78a5dc1107bd253681cc6f71c40",
    "P0.3e_spr028_verification.json": "adf6a10a6c90f5ff20574c8de04fabc9fa1058c32756f9c76e068542979e471a",
    "P2.3a2_pixels_verification.json": "8bbcac851d9e6b9845ef78b36ddce6d104967f6939cc55816ebfd62ff2328be3",
    "P4.3b_pixels_2couches_verification.json": "49f0f6c40ad88d54e1a7cb1f89e80d43694c45fb425d8052709ce50424351c2c",
    "P4.3b_pixels_verification.json": "37c35353eca189440d3342ee2521482d8d5befdc390794ea7bd5a604d60bed96",
    "P6.3_boot_chain_v2.json": "37e0581dac80f1e2f2d5721b231bc2ac992267a6225ba8621361bcc2f1ec8597",
    "P6.3_pixel_verification.json": "3abc66a0c0c378b436e9e4032df5ffaf906c4756abec4e31115678778a33b7e8",
    "P6.3a2_obj_verification.json": "b28681bb13f031bf18432fe53cd8b0afd59b2850cdaf2c5cf38a49bd0bfea726",
    "P6.3a3_composition_verification.json": "2615b9f66d2a81938f9df70f2bf32c56d4ecd1f1e1dd69d7751b6d16912bb0e5",
    "step46_p59_reopened.json": "ae0efc4ca413bfddcbacb45323e5c8c2036d74e95c7dff3cee7270641afd162f",
    "step47b_p59b_reopened.json": "1be215c582b10dc5dfbab4625272319298629a4ecd2ef7ae6837d5fac7840861",
    "step47c_p59c_reopened.json": "33845051f36d66dbacd353c45a849afe8db36ee1f5b70d68cb6b90bfca2df7ed",
    "step47d_p59d_reopened.json": "8ffc5d71ed38aeafb93f5190dc1d1fe5e4370b9ef0f09a98cc2553ecfa1f03ef",
    "step_p21_codec1_verification.json": "1976c10b9074fb95efad746dd1b5a8de7f648fc5798b3951a487ab7be0706f5c",
    "step_p22_codec3_verification.json": "12909a1ba98dd8ec4088576a9a823c9cf1fed502338982bed28f2b1a200c37a2",
    "step_p23_codec_other_verification.json": "8312533df78eea8322e543295c4b7f2c17bcd5dc8bd02c39a5911d03b3f74b25",
    "step_p24_drawkinds_verification.json": "8c350a912c4510db7b0c0f0bcbb0a93c1d800b5a2c2f88421f957f2d56af8253",
    "step_p25_timeline_verification.json": "e4ea20bc7bb42b541be606a07491cf27b6931af0d7f20f30b04742ed4f917181",
    "step_p26_frames_null_verification.json": "351b7e3b9568b04efdf507c442c03ae5dc45f22e4dff79f20ff7047cfea86ccf",
    "step_p31_modes_verification.json": "4dd76c63eb81a3dff71184ace1f90412d90c9fe6fe3ae735b7e759894dca3b3f",
    "step_p32_mode12_verification.json": "e6236dde46da2139f8a792ead2b2028665e4f9b1736d2ec7cc14c0ecad917095",
    "step_p41_shapes_verification.json": "156654a8d64dfaa67c300fdfed06ac0a27a236449c0c2d44d53f4725188a37bd",
    "step_p43a_layers_verification.json": "4c59bc93c0bdce3d1d79cdeb110fd3b7372e4e6d646ebcef08c0a14426cdee18",
    "step_p44_shadow_verification.json": "0e9dd2b8f2d1f75e79b2b1eb233f4075dac96c1597bb2bda2f081e7c648781f0",
}


def load(name):
    """Une preuve lue est exactement celle qui a été relue : tout autre contenu est refusé."""
    content = (WORK / name).read_bytes()
    assert sha(content) == PROOF_SHA256[name], f"work/{name} : contenu différent de la preuve relue"
    return json.loads(content)


def u32(at):
    return struct.unpack_from("<I", ROM, at - BASE if at >= BASE else at)[0]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def span(address, length):
    return {"address": hex(address), "bytes": length, "sha256": sha(ROM[address - BASE:address - BASE + length])}


# --- octets de la ROM ---

def metadata(sprite):
    return ROM[META + sprite * 20:META + sprite * 20 + 20]


def func_2544(source):
    """Décodeur type 01 de la ROM, au banc : (octets produits, octets de ROM consommés)."""
    stop, destination = 0x0200F000, 0x02010000
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(BASE, len(ROM))
    uc.mem_write(BASE, ROM)
    uc.mem_map(0x02000000, 0x40000)
    last = [source]

    def on_read(_, __, address, size, ___, ____):
        if address >= source:
            last[0] = max(last[0], address + size)

    uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=BASE, end=BASE + len(ROM) - 1)
    for register, value in ((UC_ARM_REG_CPSR, 0x1F), (UC_ARM_REG_SP, 0x0203F000), (UC_ARM_REG_LR, stop),
                            (UC_ARM_REG_R0, source), (UC_ARM_REG_R1, destination)):
        uc.reg_write(register, value)
    uc.emu_start(0x08002544, stop, count=5_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == stop
    return bytes(uc.mem_read(destination, uc.reg_read(UC_ARM_REG_R1) - destination)), last[0] - source


def resource_address(sprite):
    at = NUMBERS
    while struct.unpack_from("<h", ROM, at + 2)[0] != sprite:
        at += 4
        assert struct.unpack_from("<h", ROM, at + 2)[0] != 0 and at < NUMBERS + 400, "ressource absente"
    entry = BASE + RESOURCES + struct.unpack_from("<h", ROM, at)[0] * 4
    return entry, u32(entry)


def directory(sprite):
    """Répertoire de frames en ROM : les pointeurs consécutifs vers des flux placés avant lui."""
    table = u32(META + sprite * 20 + 12)
    pointers = []
    while BASE <= u32(table + 4 * len(pointers)) < table:
        pointers.append(u32(table + 4 * len(pointers)))
    return table, pointers


class Reads(bytes):
    """ROM qui retient la fin de la plage lue, pour mesurer la longueur d'un flux compressé."""
    end = 0

    def __getitem__(self, key):
        self.end = max(self.end, key.stop if isinstance(key, slice) else key + 1)
        return super().__getitem__(key)


TRACKED = Reads(ROM)


def lz(address):
    TRACKED.end = 0
    data = unpack_frame(TRACKED, address)
    return data, TRACKED.end - (address - BASE)


def stream(sprite, frame):
    """(description publiable, flux de dessin, image déjà décodée) d'une frame, depuis la ROM seule."""
    meta = metadata(sprite)
    info = {"sprite": sprite, "frame": frame, "codec": meta[10]}
    if u32(META + sprite * 20 + 12) == 0:
        entry, source = resource_address(sprite)
        pack, length = func_2544(source)
        info |= {"resource_table_entry": hex(entry), "frames_in_resource": struct.unpack_from("<I", pack)[0] // 4} | span(source, length)
        data = pack[struct.unpack_from("<I", pack, frame * 4)[0]:]
        return info, data, None
    table, pointers = directory(sprite)
    address = pointers[frame]
    start = address - BASE
    if meta[10] == 1:
        pixels, length = func_2544(address)
        return info | span(address, length), None, pixels
    if meta[10] == 3:
        data, length = lz(address)
        info["compressed"] = struct.unpack_from("<H", ROM, start)[0] != 0
        return info | span(address, length), data, None
    assert meta[10] == 0, f"codec {meta[10]} inconnu"
    end = ROM.index(0, start) + 1  # l'octet nul termine le flux de dessin
    return info | span(address, end - start), ROM[start:end], None


def script(sprite, animation):
    """Script d'une animation, sur les octets que sa lecture atteint."""
    address = u32(u32(META + sprite * 20 + 16) + animation * 4)
    start, todo, visited = address - BASE, [0], set()
    while todo:  # 0xfd saute, 0xef, 0xf1 et 0xfe terminent
        position = todo.pop()
        if position in visited:
            continue
        visited.add(position)
        assert position < 256
        command, argument = ROM[start + position], ROM[start + position + 1]
        if command == 0xFD:
            todo.append(argument)
        elif command not in (0xEF, 0xF1, 0xFE):
            todo.append(position + 2)
    return {"sprite": sprite, "animation": animation} | span(address, max(visited) + 2)


def compose(layers, mode=0):
    """Image d'un objet, couches (sprite, frame) dessinées dans l'ordre donné ; frame 0xff : rien."""
    width, height = metadata(layers[0][0])[:2]
    pixels = bytearray(width * height)
    for sprite, frame in layers:
        if frame == 0xFF:
            continue
        _, data, decoded = stream(sprite, frame)
        if decoded is not None:
            assert len(layers) == 1 and mode == 0 and len(decoded) == len(pixels)
            pixels = bytearray(decoded)
        elif mode:
            pixels = bytearray(draw_model(ROM, data, mode, 3, bytes(pixels))[0])
        else:
            draw_identity(data, pixels)
    return bytes(pixels), width, height


def image(layers, published, animation=0, mode=0, form="pixels"):
    return {"layers": layers, "published": published, "animation": animation, "mode": mode, "form": form}


# --- preuves de pixels ---

def frame_of(sprite, pointer):
    return directory(sprite)[1].index(int(pointer, 16))


def pixel_proof(branch, name):
    """Lit la preuve de cette branche : témoin, comptes, images à redécoder, palettes, contrôles."""
    data = load(name)
    kind, _, value = branch.partition("=")
    proof = {"mirrored": None, "mode": 0, "checks": {"rom_sha1 de la preuve égal à la ROM lue": data.get("rom_sha1") == ROM_SHA1}}
    checks = proof["checks"]
    if name == "P0.3e_drawkinds_verification.json":
        case = next(c for c in data["cases"] if (c["frames_null"] if branch == "frames=null" else c["draw_kind"] == int(value)))
        checks |= {"VRAM égale au modèle": case["vram_equals_rom_model"], "témoin sans sprite détecté": case["control_without_sprite_mismatches"] > 0}
        images = [image([(l["id"], l["frame"]) for l in o["layers"] if l["priority"] <= 3 and l["frame"] != 0xFF], published)
                  for o, published in zip(case["objects"], case["rom_model_sha256"], strict=True)]
        proof |= {"sprite": case["sprite"], "compared": case["compared_pixels"], "wrong": case["pixel_mismatches"],
                  "images": images, "palettes": [case["obj_palette_sha256"]], "mirrored": any(o["mirror"] for o in case["objects"])}
    elif name == "P0.3e_opcodes_verification.json":
        case = next(c for c in data["cases"] if c["opcode"] == value)
        checks |= {"VRAM égale au modèle": case["vram_equals_rom_model"], "témoin faux détecté": case["control_pixel_mismatches"] > 0}
        proof |= {"sprite": case["sprite"], "compared": case["compared_pixels"], "wrong": case["pixel_mismatches"],
                  "images": [image([(case["sprite"], case["frame"])], case["rom_model_sha256"], case["animation"])],
                  "palettes": [case["obj_palette_sha256"]]}
    elif name == "P0.3e_shadow_verification.json":
        state = value  # on ou off
        run, tile = data["runs"][state], data["shadow_tile"]
        checks |= {"tuile d'ombre identifiée dans la ROM": int(tile["address"], 16) == SHADOW_TILE
                   and tile["sha256"] == span(SHADOW_TILE, tile["bytes"])["sha256"] and tile["occurrences_in_rom"] == 1,
                   "tuile d'ombre en VRAM égale à la ROM": run["shadow_vram_equals_rom"],
                   "sprites en VRAM égaux au modèle": run["sprite_vram_equals_rom_model"],
                   "témoin à tuile fausse détecté": sum(c["control_false_tile_mismatches"] for c in data["cases"]) > 0,
                   "huit ombres avec, aucune sans": data["shadow_objects_in_oam"] == {"on": 8, "off": 0}}
        proof |= {"sprite": data["witness_sprite"], "compared": sum(c["compared_pixels"] for c in data["cases"]),
                  "wrong": sum(c[f"mismatches_shadow_{state}"] for c in data["cases"]),
                  "images": [image([(o["sprite"], o["frame"])], o["rom_model_sha256"]) for o in run["objects"]],
                  "palettes": [run["obj_palette_sha256"]], "shadow_tile": span(SHADOW_TILE, tile["bytes"])}
    elif name.startswith("P0.3e_layers"):
        assert all(len(c["layers"]) == int(value) for c in data["cases"])
        images = [image([(c["layers"][int(i)]["sprite"], c["layers"][int(i)]["frame"]) for i in c["predicted_order"]], c["rom_model_sha256"])
                  for c in data["cases"]]
        checks["tuiles égales au modèle"] = all(c["tile_mismatches"] == 0 for c in data["cases"])
        proof |= {"sprite": data["cases"][0]["layers"][0]["sprite"], "compared": sum(c["compared_pixels"] for c in data["cases"]),
                  "wrong": sum(c["pixel_mismatches"] for c in data["cases"]), "images": images, "palettes": [data["obj_palette_sha256"]]}
    elif name == "P0.3e_spr028_verification.json":
        proof |= {"sprite": int(data["witness"][4:]), "compared": data["rgb_pixels_compared"], "wrong": data["rgb_mismatches"],
                  "images": [image([(28, data["frame_table_index"])], data["decoded_sha256"])],
                  "palettes": [data["obj_palette_sha256"]], "mirrored": data["mirrored"]}
    elif name.startswith("step_p41"):
        case = next(c for c in data["cases"] if c["branch"] == value) if kind == "forme" else data["cases"][0]
        found = case["matched_objects"]
        checks["frame publiée au répertoire"] = frame_of(case["sprite"], case["frame_pointer"]) == case["frame"]
        proof |= {"sprite": case["sprite"], "compared": sum(o["compared_pixels"] for o in found),
                  "wrong": sum(o["framebuffer_pixel_mismatches"] for o in found),
                  "images": [image([(case["sprite"], case["frame"])], case["model_pixels_sha256"])],
                  "palettes": [case["video_sha256"]["palette"]]}
    elif name.startswith("step_p43a"):
        assert len(data["active_layers"]) == int(value)
        found = data["matched_objects"]
        frames = {l["sprite"]: l["frame"] for l in data["active_layers"]}
        images = [image([(l["sprite"], frames[l["sprite"]])], l["standalone_pixels_sha256"]) for l in data["layer_decodes"]]
        order = next(o for o in data["candidate_orders"] if o["draw_order"] == data["observed_matching_order"])
        images.append(image([(s, frames[s]) for s in order["draw_order_sprites"]], order["candidate_tile_sha256"], form="tiles"))
        proof |= {"sprite": data["active_layers"][0]["sprite"], "compared": data["dimensions"][0] * data["dimensions"][1] * len(found),
                  "wrong": sum(o["framebuffer_pixel_mismatches"] for o in found), "images": images,
                  "palettes": [data["video_sha256"]["palette"]]}
    elif name.startswith(("step_p31", "step_p32")):
        case = next(m for m in data["modes"] if m["mode"] == int(value))
        sprite = data["sprite"]["id"]
        checks["tuiles égales au modèle"] = case["tile_byte_mismatches"] == 0
        proof |= {"sprite": sprite, "compared": 1024, "wrong": case["framebuffer_pixel_mismatches"], "mode": int(value),
                  "images": [image([(sprite, case["selected_frame"])], case["model_tiles_sha256"], mode=int(value), form="tiles")],
                  "palettes": [case["palette_sha256"]]}
    elif name.startswith("step_p21"):
        sprite, found = data["sprite"], data["comparison"]["matched_objects"]
        checks["objets égaux au modèle"] = all(o["pixels_sha256"] == sprite["decoded_sha256"] for o in found)
        proof |= {"sprite": sprite["id"], "compared": 512 * len(found), "wrong": sum(o["all_pixel_mismatches"] for o in found),
                  "images": [image([(sprite["id"], frame_of(sprite["id"], sprite["frame_pointer"]))], sprite["decoded_sha256"])],
                  "palettes": [data["private_dumps"]["palette"]["sha256"]]}
    elif name.startswith("step_p22"):
        sprite = data["sprite"]
        checks["frame publiée au répertoire"] = frame_of(sprite["id"], sprite["frame_pointer"]) == sprite["frame_table_index"]
        proof |= {"sprite": sprite["id"], "compared": 1024, "wrong": data["ppu"]["all_1024_pixel_mismatches"],
                  "images": [image([(sprite["id"], sprite["frame_table_index"])], sprite["pixels_sha256"], sprite["animation"])],
                  "palettes": [data["private_artifacts"]["palette_sha256"]]}
    else:
        raise AssertionError(f"preuve inconnue : {name}")
    return proof


# --- exécution ---

def sprites_named(node):
    """Sprites nommés par une preuve d'exécution, quelle que soit sa forme."""
    found = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("sprite", "sprite_id", "witness_sprite", "id") and isinstance(value, int):
                found.add(value)
            elif key == "witness" and isinstance(value, str) and value.startswith("SPR_"):
                found.add(int(value[4:]))
            else:
                found |= sprites_named(value)
    elif isinstance(node, list):
        for value in node:
            found |= sprites_named(value)
    return found


def execution_proof(link, sprite):
    name = link.removeprefix("work/")
    data = load(name)
    assert data.get("rom_sha1", ROM_SHA1) == ROM_SHA1, "preuve d'exécution sur une autre ROM"
    assert sprite in sprites_named(data), f"la preuve d'exécution {link} ne nomme pas SPR_{sprite:03}"
    return {"path": link, "sha256": PROOF_SHA256[name]}


def chain(sprite, proof, streams, trace):
    """Fonctions du trajet de ce témoin : (appelées et citées, jamais appelées, adresses à ancrer)."""
    witness = trace["witnesses"][f"SPR_{sprite:03}"]["selection"]
    mode, codec = proof["mode"], metadata(sprite)[10]
    if mode:  # les décodeurs d'un mode de dessin sont relevés sous ce mode
        assert sprite == 0
    drawing = trace["draw_modes_SPR_000"][str(mode)]["calls"] if mode else witness
    cited, missing, anchors = {}, [], set()

    def need(link, function, calls, keys, rom, sources=None, ram=False):
        hits = [(k, calls[k]) for k in keys if k in calls]
        if sources is not None:
            hits = [(k, c) for k, c in hits if sources & {int(v, 16) for v in c["rom_r0"]}]
        if not hits:
            missing.append(f"{link} {function}" + (" sur les flux du témoin" if sources else ""))
            return
        key, call = hits[0]
        entry = {"function": function, "rom": hex(rom), "executed_at": call["address"], "calls": call["calls"]}
        if "@" in key:
            entry["instance"] = "copie en RAM" + (", égale à la ROM" if ram else "")
        cited.setdefault(link, []).append(entry)
        anchors.add(rom)
        if "@0x" in key:
            anchors.add(int(key.split("@")[1], 16))

    def plain(link, function, address, calls=witness):
        need(link, function, calls, [function], address)

    def copy(link, function, rom, instances, calls, sources=None):
        need(link, function, calls, [f"{function}@{a}" for a in instances], rom, sources, ram=True)

    null = u32(META + sprite * 20 + 12) == 0
    own = [s for s in streams if s["sprite"] == sprite]
    plain("M1", "Func_185008", 0x08185008)
    plain("M2", "Func_bc70", 0x0800BC70)
    plain("M2", "Func_b8ac", 0x0800B8AC)
    if null:
        plain("M3", "Func_b6b8", 0x0800B6B8)
        plain("M3", "Func_b798", 0x0800B798)
    plain("M4-M6", "Func_12d70", 0x08012D70)
    plain("M4-M6", "Func_aa0c", 0x0800AA0C)

    decoder_9bb8, sources_9bb8 = False, None
    if null or codec == 1:
        sources = {resource_address(sprite)[1]} if null else set(directory(sprite)[1])
        need("M7", "Func_5340", drawing, ["Func_5340"], 0x08005340, sources)
        need("M7", "Func_2544", drawing, ["Func_2544@copie"], 0x08002544, sources, ram=True)
        decoder_9bb8 = null
    elif codec == 3:
        pointers = directory(sprite)[1]
        if mode:
            need("M7", "Func_a97c", drawing, ["Func_a97c"], 0x0800A97C, set(pointers))
            decoder_9bb8 = True
        else:
            raw = {p for p in pointers if struct.unpack_from("<H", ROM, p - BASE)[0] == 0}
            for compressed in sorted({s["compressed"] for s in own}):
                subset = set(pointers) - raw if compressed else raw
                need("M7", "Func_d30", drawing, ["Func_d30@0x30005c0"], 0x08000D30, subset, ram=True)
                if not compressed:  # une frame compressée est écrite par Func_d30 lui-même
                    decoder_9bb8, sources_9bb8 = True, {p + 2 for p in raw}
    else:
        assert codec == 0, f"codec {codec} inconnu"
        decoder_9bb8, sources_9bb8 = True, set(directory(sprite)[1])
    if decoder_9bb8:
        copy("M8", "Func_9bb8", 0x08009BB8, ["0x300347c"], drawing, sources_9bb8)

    plain("M9", "Func_3fa4", 0x08003FA4)
    copy("M9", "Func_a418", 0x0800A418, ["0x3003400"], witness)
    plain("M10", "Func_4838", 0x08004838)
    plain("M11", "Func_b168", 0x0800B168)
    if proof["mirrored"] is not False:  # la matrice ne sert qu'aux objets en miroir
        plain("M11", "Func_3d28", 0x08003D28)
    plain("M12", "Func_3e10", 0x08003E10)
    copy("M12", "Func_1dc8", 0x08001DC8, ["0x3002400", "0x300387c"], witness)
    plain("M13", "Func_3650", 0x08003650)
    return cited, missing, anchors


CODEC_PATH = {
    0: "codec 0 : aucun décodeur ; Func_9bb8 (copie en 0x0300347c) dessine le flux brut de la ROM",
    1: "codec 1 : Func_5340 copie Func_2544 en RAM, qui écrit les pixels",
    3: "codec 3 : Func_d30 (frame brute, puis Func_9bb8 ; frame compressée, seule) ; "
       "sous un mode de dessin : Func_a97c puis Func_9bb8",
}
# Func_d30 n'est annotée qu'à son adresse d'exécution en RAM
RAM_ONLY = {0x08000D30}
DATA_ANCHORS = {0x0800779C, 0x04000000}  # palette en ROM, registre d'affichage


def ghidra_anchors():
    found = set()
    for name in ("step46_p59_reopened.json", "step47b_p59b_reopened.json", "step47c_p59c_reopened.json",
                 "step47d_p59d_reopened.json"):
        if not (WORK / name).exists():
            continue
        data = load(name)
        if data["verified"] and data["state"]["rom_sha1"] == ROM_SHA1:  # sinon ses ancres manquent : lignes ouvertes
            found |= {int(a["address"], 16) for a in data["state"]["anchors"] if a["mapped"] and a["comment"]}
    return found


# --- lignes ---

def palette_status(hashes, measured):
    """Une preuve ne publie qu'une empreinte : elle vaut la ROM si une palette mesurée égale à la ROM la porte."""
    return {"rom": span(BASE + PALETTE.start, PALETTE.stop - PALETTE.start), "published_sha256": hashes,
            "equals_rom": all(h in measured for h in hashes)}


def measured_palettes(trace):
    measured = {sha(ROM[PALETTE])}
    for entry in (*trace["witnesses"].values(), *trace["draw_modes_SPR_000"].values()):
        if entry["obj_palette_sha256"] == sha(ROM[PALETTE]):
            measured |= {entry["palette_ram_sha256"], entry["obj_palette_512_sha256"]}
    return measured


def attest(row, anchors):
    branch = row["branche"]
    name = row["lien_pixels_candidat"].removeprefix("work/")
    name = REDONE.get(name, name)
    line = {"branch": branch, "status": "ouverte", "pixel_proof": f"work/{name}"}
    failures = line["failures"] = []
    try:
        expected = EXPECTED.get(branch) or EXPECTED[branch.partition("=")[0] + "=*"]
        for column, proof_name in zip(("lien_execution_candidat", "lien_pixels_candidat"), expected):
            assert row[column] == f"work/{proof_name}", f"{column} : preuve d'une autre branche, attendue work/{proof_name}"
        trace = load("P0.3e_functions_by_witness.json")
        assert trace["rom_sha1"] == ROM_SHA1, "trace d'exécution sur une autre ROM"
        proof = pixel_proof(branch, name)
        sprite = proof["sprite"]
        line["witness"] = f"SPR_{sprite:03}"
        assert row["temoin_candidat"].startswith(line["witness"]), "témoin différent de la matrice"
        meta = metadata(sprite)
        kind, _, value = branch.partition("=")
        taken = {"codec=1": meta[10] == 1, "codec3_raw": meta[10] == 3, "codec3_compressed": meta[10] == 3,
                 "codec=autre (hors 1 et 3)": meta[10] not in (1, 3), "frames=null": u32(META + sprite * 20 + 12) == 0}
        if not (meta[4] == int(value) if kind == "drawKind" else taken.get(branch, True)):
            failures.append("le témoin n'emprunte pas la branche")

        failures += [f"contrôle manqué : {k}" for k, ok in proof["checks"].items() if not ok]
        if not (proof["wrong"] == 0 and proof["compared"] > 0):
            failures.append(f"pixels : {proof['wrong']} écarts sur {proof['compared']}")

        streams, scripts, images = {}, {}, []
        for shown in proof["images"]:
            composed, width, height = compose(shown["layers"], shown["mode"])
            model = sha(tile_model(composed, width, height) if shown["form"] == "tiles" else composed)
            images.append(shown | {"rom_model_sha256": model})
            if model != shown["published"]:
                failures.append(f"image {shown['layers']} redécodée de la ROM différente de l'empreinte publiée")
            for part, frame in shown["layers"]:
                if frame != 0xFF:
                    streams[part, frame] = stream(part, frame)[0]
                scripts[part, shown["animation"]] = script(part, shown["animation"])
        if branch in ("codec3_raw", "codec3_compressed"):
            wanted = branch == "codec3_compressed"
            if not any(s.get("compressed") == wanted for s in streams.values()):
                failures.append("aucune frame de cette forme dans la preuve")
        directories = {}
        for part, _ in scripts:
            if u32(META + part * 20 + 12):
                table, pointers = directory(part)
                directories[part] = {"sprite": part, "frames": len(pointers)} | span(table, 4 * len(pointers))
        line |= {"rom": {"metadata": [{"sprite": p} | span(BASE + META + p * 20, 20) for p in sorted({p for p, _ in scripts})],
                         "codec": meta[10], "draw_kind": meta[4], "size": list(meta[:2]),
                         "directories": list(directories.values()), "streams": list(streams.values()), "scripts": list(scripts.values())},
                 "images": images, "pixels_compared": proof["compared"], "pixel_mismatches": proof["wrong"]}
        if "shadow_tile" in proof:
            line["rom"]["shadow_tile"] = proof["shadow_tile"]

        line["palette"] = palette_status(proof["palettes"], measured_palettes(trace))
        if not line["palette"]["equals_rom"]:
            failures.append("palette OBJ chargée différente de la ROM, ou non mesurée")

        line["execution_proof"] = execution_proof(row["lien_execution_candidat"], sprite)
        cited, missing, cited_addresses = chain(sprite, proof, list(streams.values()), trace)
        line |= {"functions": cited, "functions_never_called": missing}
        line["decoder"] = CODEC_PATH[meta[10]]
        notes = []
        if proof["mirrored"] is False:
            notes.append("Func_3d28 non citée : aucun objet en miroir dans la preuve de pixels")
        if not streams:
            notes.append("image attendue vide (frame 0xff) : aucun flux de frame affiché, aucun décodeur cité")
        if notes:
            line["notes"] = notes
        failures += [f"jamais appelée pour ce témoin : {m}" for m in missing]
        unanchored = sorted(hex(a) for a in (cited_addresses - RAM_ONLY) | DATA_ANCHORS if a not in anchors)
        line["functions_without_ghidra_anchor"] = unanchored
        if unanchored:
            failures.append(f"sans ancre Ghidra : {', '.join(unanchored)}")
    except Exception as error:  # preuve absente, illisible ou d'une autre forme : la ligne reste ouverte
        failures.append(f"preuve manquante ou discordante : {type(error).__name__} {error}")
    if not failures:
        line["status"] = "quatre preuves"
    return line


# --- témoin en jeu ---

def natural_witness(anchors):
    """SPR_018 et sa couche SPR_226 sur la première carte (work/step205.md)."""
    result = {"witness": "SPR_018 et SPR_226, objet 0x03002000", "status": "ouverte"}
    failures = result["failures"] = []
    try:
        boot, model = load("P6.3_boot_chain_v2.json"), load("P6.3a2_obj_verification.json")
        prediction, screen = load("P6.3a3_composition_verification.json"), load("P6.3_pixel_verification.json")
        sprites, layers, streams, scripts, directories = (18, 226), [], [], [], []
        for sprite, layer, decoded in zip(sprites, boot["layers"], model["streams"], strict=True):
            table, pointers = directory(sprite)
            scripts_table = u32(META + sprite * 20 + 16)
            assert (int(layer["frames_table"], 16), int(layer["scripts_table"], 16)) == (table, scripts_table)
            animation = next(i for i in range(metadata(sprite)[5]) if u32(scripts_table + 4 * i) == int(layer["script"], 16))
            info, data, _ = stream(sprite, layer["frame"])
            assert info["address"] == layer["frame_pointer"] == decoded["frame_address"], "frame affichée différente"
            assert sha(data) == decoded["frame_stream_sha256"], "flux décodé de la ROM différent de la preuve"
            layers.append((sprite, layer["frame"]))
            streams.append(info | {"decoded_sha256": sha(data)})
            scripts.append(script(sprite, animation))
            directories.append({"sprite": sprite, "frames": len(pointers)} | span(table, 4 * len(pointers)))
        composed, width, height = compose(layers)
        assert sha(composed) == model["indices_sha256"], "image redécodée différente du modèle publié"
        assert sha(tile_model(composed, width, height)) == model["tiled_indices_sha256"]

        captured = (WORK / "P6.3a1_private/palette.bin").read_bytes()
        assert sha(captured) == model["source_sha256"]["work/P6.3a1_private/palette.bin"]
        assert captured[0x200:0x3C0] == ROM[PALETTE], "palette OBJ capturée différente de la ROM"
        assert all(d["rom_sha1"] == ROM_SHA1 for d in (model, prediction, screen))
        assert screen["compared_pixels"] == 1024 and screen["mismatches"] == 0 and screen["control_sprite_in_front_mismatches"] > 0
        assert screen["prediction_sha256"] == prediction["prediction_sha256"]
        visible = screen["pixels_by_source"]["OAM14"]
        assert visible > 0, "aucun pixel du sprite visible à l'écran"

        pointers = {int(s["address"], 16) for s in streams}
        cited, missing, addresses = {}, [], set()
        # maillon, fonction, adresse ROM, copie en RAM, position et valeurs attendues des arguments
        for link, function, rom, ram, argument, values in (
                ("M1", "Func_185008", 0x08185008, None, 0, {0x12, 0xE2}), ("M2", "Func_bc70", 0x0800BC70, None, 0, {0x12}),
                ("M2", "Func_b8ac", 0x0800B8AC, None, 1, {0x12, 0xE2}), ("M4-M6", "Func_aa0c", 0x0800AA0C, None, 0, {0x03002000}),
                ("M7", "Func_d30", 0x08000D30, "0x30005c0", 0, pointers),
                ("M8", "Func_9bb8", 0x08009BB8, "0x300347c", 0, {p + 2 for p in pointers}),
                ("M9", "Func_3fa4", 0x08003FA4, None, 3, {0x03002000}), ("M9", "Func_a418", 0x0800A418, "0x3003400", None, None),
                ("M10", "Func_4838", 0x08004838, None, None, None), ("M11", "Func_b168", 0x0800B168, None, 0, {0x03002000}),
                ("M12", "Func_3e10", 0x08003E10, None, None, None), ("M12", "Func_1dc8", 0x08001DC8, "0x300387c", None, None),
                ("M13", "Func_3650", 0x08003650, None, None, None)):
            key = f"{function}@{ram}" if ram else function
            call = boot["calls"].get(key, {"calls": 0, "last": []})
            seen = {int(c["r0_r3"][argument], 16) for c in call["last"]} if argument is not None else set()
            copied = not ram or boot["ram_copies_at_frame_7801"][key]["equal_rom"]
            if not call["calls"] or not copied or (values and not values <= seen):
                missing.append(f"{link} {function}")
                continue
            entry = {"function": function, "rom": hex(rom), "executed_at": call["address"], "calls": call["calls"]}
            if values:
                entry["observed_arguments"] = sorted(hex(v) for v in values)
            cited.setdefault(link, []).append(entry)
            addresses |= {rom} | ({int(ram, 16)} if ram else set())
        unanchored = sorted(hex(a) for a in (addresses - RAM_ONLY) | DATA_ANCHORS if a not in anchors)
        failures += [f"appel non observé : {m}" for m in missing]
        if unanchored:
            failures.append(f"sans ancre Ghidra : {', '.join(unanchored)}")
        result |= {"rom": {"metadata": [{"sprite": s} | span(BASE + META + s * 20, 20) for s in sprites],
                           "directories": directories, "streams": streams, "scripts": scripts,
                           "palette": span(BASE + PALETTE.start, PALETTE.stop - PALETTE.start)},
                   "palette_equals_rom": True, "model_indices_sha256": sha(composed),
                   "pixels_compared": 1024, "pixel_mismatches": 0, "sprite_pixels_visible": visible,
                   "statement": f"{visible} pixels du sprite visibles sur 1 024 ; les autres viennent du décor et d'autres objets",
                   "functions": cited, "functions_never_called": missing, "functions_without_ghidra_anchor": unanchored,
                   "not_on_this_path": "Func_b6b8 et Func_b798 (sprites sans frames), Func_12d70 (aucun appel en jeu), Func_3d28 (objet sans miroir)",
                   "limits": "Func_4838, Func_a418, Func_3e10, Func_1dc8 et Func_3650 sont observées pendant le jeu sans argument propre à cet objet",
                   "execution_proof": "work/P6.3_boot_chain_v2.json"}
    except Exception as error:
        failures.append(f"preuve manquante ou discordante : {type(error).__name__} {error}")
    if not failures:
        result["status"] = "quatre preuves"
    return result


def absences():
    """Aucun sprite sélectionnable n'a une taille non multiple de 8, ni l'opcode 0xf5 dans ses scripts."""
    odd, waits, scripts = [], [], 0
    for sprite in range(512):
        meta = metadata(sprite)
        if not meta[0]:
            continue
        if meta[0] % 8 or meta[1] % 8:
            odd.append(sprite)
        for i in range(meta[5]):
            read = script(sprite, i)
            start = int(read["address"], 16) - BASE
            if 0xF5 in ROM[start:start + read["bytes"]:2]:
                waits.append((sprite, i))
            scripts += 1
    return {"forme=nonmultiple_of_8": odd, "opcode=0xf5": waits, "scripts_checked": scripts}


def main():
    anchors = ghidra_anchors()
    missing = absences()
    lines = []
    for row in csv.DictReader((WORK / "P7.1_controle_branches.tsv").open(), delimiter="\t"):
        branch = row["branche"]
        if branch in missing:
            lines.append({"branch": branch, "status": "absence prouvée"} if not missing[branch]
                         else {"branch": branch, "status": "ouverte", "failures": [f"présente : {missing[branch]}"]})
        elif branch in LIMITS:
            lines.append({"branch": branch, "status": "limite", "note": LIMITS[branch]})
        else:
            lines.append(attest(row, anchors))
    natural = natural_witness(anchors)
    counts = {s: sum(line["status"] == s for line in lines) for s in ("quatre preuves", "absence prouvée", "limite", "ouverte")}
    assert len({line["branch"] for line in lines}) == len(lines) == 46
    pixels = sum(line.get("pixels_compared", 0) for line in lines)
    Path(sys.argv[1]).write_text(json.dumps(
        {"step": "P0.3e", "rom_sha1": ROM_SHA1, "counts": counts, "natural_witness_status": natural["status"],
         "scripts_checked_for_absences": missing["scripts_checked"], "pixels_compared": pixels,
         "execution_limit": "appels relevés par sprite témoin, à sa sélection dans le visualiseur (et sous chaque mode de dessin "
                            "pour les lignes draw_mode), pas sous le protocole propre à chaque preuve de pixels",
         "lines": lines, "natural_witness": natural}, indent=1, ensure_ascii=False) + "\n")
    print(counts, "témoin en jeu", natural["status"], "scripts", missing["scripts_checked"], "pixels", pixels)
    for line in (*lines, natural):
        if line["status"] == "ouverte":
            print(line.get("branch", "témoin en jeu"), line["failures"])
    sys.exit(1 if counts["ouverte"] or natural["status"] == "ouverte" else 0)


if __name__ == "__main__":
    main()
