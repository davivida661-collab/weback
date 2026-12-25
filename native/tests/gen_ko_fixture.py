"""Generate a minimal aarch64 ELF64 relocatable .ko fixture for ko_patch tests.

The fixture carries the pieces ko_patch.c touches: a setenforce call site with
an R_AARCH64_CALL26 relocation, a ksu_cred reference, a ksu_manager_appid
.data symbol, a .modinfo vermagic string, and trailing zero padding for the
vermagic rewrite.
"""
import struct
from pathlib import Path

RELEASE = "6.12.69-test"
APPID = 0xFFFFFFFF


def _sym(name_off, info, shndx, value, size):
    return struct.pack("<IBBHQQ", name_off, info, 0, shndx, value, size)


def _rel(off, symidx, rtype, addend=0):
    return struct.pack("<QQq", off, (symidx << 32) | rtype, addend)


def _shdr(name, typ, flags, off, size, link=0, info=0, align=1, entsize=0):
    return struct.pack(
        "<IIQQQQIIQQ", name, typ, flags, 0, off, size, link, info, align, entsize
    )


def build_fixture(release=RELEASE, appid=APPID):
    text = bytearray(0x40)
    struct.pack_into("<I", text, 0x00, 0x94000000)  # bl setenforce
    struct.pack_into("<I", text, 0x04, 0x94000000)  # bl is_manager_apk
    struct.pack_into("<I", text, 0x08, 0x2A0003F5)  # mov w21, w0 (caller)
    struct.pack_into("<I", text, 0x10, 0x90000008)  # adrp x8, ksu_cred
    struct.pack_into("<I", text, 0x14, 0xF9400109)  # ldr x9, [x8]

    data = bytearray(0x10)
    struct.pack_into("<I", data, 0, appid)

    modinfo = bytearray(0x40)
    old = b"vermagic=old SMP preempt mod_unload modversions aarch64\0"
    modinfo[: len(old)] = old

    strtab = b"\0setenforce\0ksu_cred\0track_throne\0ksu_manager_appid\0is_manager_apk\0"
    shstrtab = b"\0.text\0.data\0.modinfo\0.rela.text\0.symtab\0.strtab\0.shstrtab\0"

    off_setenforce = strtab.index(b"setenforce")
    off_ksu_cred = strtab.index(b"ksu_cred")
    off_track = strtab.index(b"track_throne")
    off_appid = strtab.index(b"ksu_manager_appid")
    off_is_manager = strtab.index(b"is_manager_apk")

    symtab = bytearray()
    symtab.extend(_sym(0, 0, 0, 0, 0))
    symtab.extend(_sym(off_setenforce, 0x10, 0, 0, 0))
    symtab.extend(_sym(off_ksu_cred, 0x10, 0, 0, 0))
    symtab.extend(_sym(off_track, 0x12, 1, 0x10, 0x10))
    symtab.extend(_sym(off_appid, 0x11, 2, 0, 4))
    # Defined in .text (shndx=1) like the real modules: patch_manager_sign
    # rewrites the CALL26 site, and patch_symbols must not count it as a
    # missing undefined symbol.
    symtab.extend(_sym(off_is_manager, 0x12, 1, 0x20, 0x10))

    rela = bytearray()
    rela.extend(_rel(0x00, 1, 283))  # R_AARCH64_CALL26 setenforce
    rela.extend(_rel(0x04, 5, 283))  # R_AARCH64_CALL26 is_manager_apk
    rela.extend(_rel(0x10, 2, 275))  # R_ADR_PREL_PG_HI21 ksu_cred
    rela.extend(_rel(0x14, 2, 286))  # R_LDST64_ABS_LO12_NC ksu_cred

    out = bytearray(64)

    def add(blob, align):
        while len(out) % align:
            out.append(0)
        off = len(out)
        out.extend(blob)
        return off

    off_text = add(text, 4)
    off_data = add(data, 4)
    off_modinfo = add(modinfo, 1)
    off_rela = add(rela, 8)
    off_symtab = add(symtab, 8)
    off_strtab = add(strtab, 1)
    off_shstrtab = add(shstrtab, 1)

    # Trailing zero gap for the vermagic rewrite.
    while len(out) % 16:
        out.append(0)
    out.extend(b"\0" * 0x100)

    while len(out) % 8:
        out.append(0)
    shoff = len(out)

    shdrs = bytearray()
    shdrs.extend(_shdr(0, 0, 0, 0, 0))
    shdrs.extend(_shdr(1, 1, 6, off_text, 0x40, align=4))
    shdrs.extend(_shdr(7, 1, 3, off_data, 0x10, align=4))
    shdrs.extend(_shdr(13, 1, 0, off_modinfo, 0x40, align=1))
    shdrs.extend(
        _shdr(22, 4, 0, off_rela, len(rela), link=5, info=1, align=8, entsize=24)
    )
    shdrs.extend(
        _shdr(33, 2, 0, off_symtab, len(symtab), link=6, info=1, align=8, entsize=24)
    )
    shdrs.extend(_shdr(41, 3, 0, off_strtab, len(strtab), align=1))
    shdrs.extend(_shdr(49, 3, 0, off_shstrtab, len(shstrtab), align=1))

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    out[0:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        1,  # ET_REL
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        0,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        8,
        7,
    )
    out.extend(shdrs)
    return bytes(out)


def write_syms(path, release=RELEASE):
    lines = [
        "# format: 1",
        f"# kernel_release: {release}",
        "# symbol_count: 2",
        "setenforce 0x1000",
        "ksu_cred 0x2000",
    ]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1] if len(sys.argv) > 1 else "fixture.ko")
    target.write_bytes(build_fixture())
    print(f"wrote {target} ({target.stat().st_size} bytes)")
