"""Tests for tools/port/port.py against synthetic vmlinux/APK fixtures."""
import argparse
import json
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "port"))
import port  # noqa: E402


def build_vmlinux() -> bytes:
    text = bytearray(0x1000)
    # BL to kmem_cache_alloc_noprof at 0x400 from do_timer_create+0x10 (0x110)
    struct.pack_into("<I", text, 0x110, 0x94000000 | 0xBC)
    # BL to kmem_cache_alloc_node_noprof at 0x500 from copy_process+0x20 (0x220)
    struct.pack_into("<I", text, 0x220, 0x94000000 | 0xB8)
    # BL to kmem_cache_alloc_noprof at 0x400 from prepare_creds+0x30 (0x330)
    struct.pack_into("<I", text, 0x330, 0x94000000 | 0x34)

    names = [
        ("do_timer_create", 0x100),
        ("copy_process", 0x200),
        ("prepare_creds", 0x300),
        ("kmem_cache_alloc_noprof", 0x400),
        ("kmem_cache_alloc_node_noprof", 0x500),
        ("selinux_state", 0x600),
        ("kptr_restrict", 0x700),
        ("kdp_enable", 0x800),
        ("creds_fast_hash", 0x900),
    ]
    strtab = b"\0"
    symtab = bytearray(24)  # null symbol
    for name, value in names:
        off = len(strtab)
        strtab += name.encode() + b"\0"
        symtab += struct.pack("<IBBHQQ", off, 0x12, 0, 1, value, 0x10)

    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    out = bytearray(64)

    def add(blob, align):
        while len(out) % align:
            out.append(0)
        off = len(out)
        out.extend(blob)
        return off

    off_text = add(text, 16)
    off_sym = add(symtab, 8)
    off_str = add(strtab, 1)
    off_shstr = add(shstr, 1)
    while len(out) % 8:
        out.append(0)
    shoff = len(out)

    def shdr(name, typ, off, size, link=0, info=0, align=1, entsize=0, flags=0):
        return struct.pack(
            "<IIQQQQIIQQ", name, typ, flags, 0, off, size, link, info, align, entsize
        )

    shdrs = (
        b"\0" * 64
        + shdr(1, 1, off_text, 0x1000, align=16, flags=6)
        + shdr(7, 2, off_sym, len(symtab), link=3, info=1, align=8, entsize=24)
        + shdr(15, 3, off_str, len(strtab), align=1)
        + shdr(23, 3, off_shstr, len(shstr), align=1)
    )
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    out[0:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 4
    )
    out.extend(shdrs)
    return bytes(out)


class PortTest(unittest.TestCase):
    @unittest.skipUnless(
        shutil.which("llvm-objdump") or Path("/usr/bin/llvm-objdump").exists()
        or Path("/home/bots/Android/Sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objdump").exists(),
        "llvm-objdump not available (install llvm or the Android NDK)",
    )
    def test_derive(self):
        with tempfile.TemporaryDirectory() as tmp:
            vmlinux = Path(tmp) / "vmlinux"
            vmlinux.write_bytes(build_vmlinux())
            args = argparse.Namespace(
                vmlinux=str(vmlinux),
                release="6.12.69-android16-6-test",
                model="SM-TEST",
                id="TEST",
                out_dir=tmp,
                kallsyms=None,
                layout=None,
                paranoid_site=0,
                android="16",
                oneui=None,
                beta=None,
            )
            self.assertEqual(port.derive(args), 0)
            prof = Path(tmp) / "TEST.profile"
            kv = {}
            for line in prof.read_text().splitlines():
                k, v = line.split("=", 1)
                kv[k] = v
            self.assertEqual(kv["release"], "6.12.69-android16-6-test")
            self.assertEqual(kv["site_slide_input"], "0x114")
            self.assertEqual(kv["site_cred"], "0x334")
            self.assertEqual(kv["addr_selinux_state"], "0x600")
            self.assertEqual(kv["addr_creds_hash"], "0x900")
            self.assertEqual(kv["cred_req"], "184")
            syms = Path(tmp) / "TEST.ko-syms.txt"
            text = syms.read_text()
            self.assertIn("# kernel_release: 6.12.69-android16-6-test", text)
            self.assertIn("selinux_state 0x600", text)

    def test_extract_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "manager.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("lib/arm64/libksud.so", b"KSud")
                zf.writestr("assets/other.txt", b"x")
            out = Path(tmp) / "ksud"
            args = argparse.Namespace(apk=str(apk), out=str(out), name=None)
            self.assertEqual(port.extract_module(args), 0)
            self.assertEqual(out.read_bytes(), b"KSud")

    def test_union_syms(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.txt"
            b = Path(tmp) / "b.txt"
            a.write_text("# format: 1\n# kernel_release: 6.12.69-x\n# symbol_count: 2\nfoo 0x10\nbar 0x20\n")
            b.write_text("# format: 1\n# kernel_release: 6.12.69-x\n# symbol_count: 2\nbar 0x20\nbaz 0x30\n")
            out = Path(tmp) / "u.txt"
            args = argparse.Namespace(out=str(out), inputs=[str(a), str(b)])
            self.assertEqual(port.union_syms(args), 0)
            text = out.read_text()
            self.assertIn("# symbol_count: 3", text)
            self.assertIn("baz 0x30", text)

    def test_validate(self):
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp) / "p.profile"
            syms = Path(tmp) / "p.ko-syms.txt"
            lines = [f"{k}=0" for k in port.REQUIRED_PROFILE_KEYS]
            lines[0] = "release=6.12.69-x"
            prof.write_text("\n".join(lines) + "\n")
            syms.write_text("# format: 1\n# kernel_release: 6.12.69-x\n# symbol_count: 1\nfoo 0x10\n")
            args = argparse.Namespace(profile=str(prof), syms=str(syms))
            self.assertEqual(port.validate(args), 0)

    def test_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            assets = Path(tmp) / "assets"
            assets.mkdir()
            (assets / "profiles.json").write_text(json.dumps({"schema": 1, "profiles": []}))
            old_assets, old_profiles, old_syms = port.ASSETS, port.PROFILES_DIR, port.SYMS_DIR
            port.ASSETS = assets
            port.PROFILES_DIR = assets / "99491-profiles"
            port.SYMS_DIR = assets / "syms"
            try:
                prof = Path(tmp) / "p.profile"
                syms = Path(tmp) / "p.ko-syms.txt"
                lines = [f"{k}=0" for k in port.REQUIRED_PROFILE_KEYS]
                lines[0] = "release=6.12.69-x"
                prof.write_text("\n".join(lines) + "\n")
                syms.write_text("# format: 1\n# kernel_release: 6.12.69-x\n# symbol_count: 1\nfoo 0x10\n")
                args = argparse.Namespace(
                    profile=str(prof), syms=str(syms), id="TEST", model="SM-TEST", family=None
                )
                self.assertEqual(port.apply(args), 0)
                catalog = json.loads((assets / "profiles.json").read_text())
                self.assertEqual(catalog["profiles"][0]["id"], "TEST")
                self.assertTrue((assets / "99491-profiles" / "TEST.profile").exists())
            finally:
                port.ASSETS, port.PROFILES_DIR, port.SYMS_DIR = old_assets, old_profiles, old_syms


if __name__ == "__main__":
    unittest.main()
