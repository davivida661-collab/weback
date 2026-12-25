"""Host ELF tests for native/ko_patch.c against a generated aarch64 fixture."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KO_PATCH = ROOT / "native" / "ko_patch.c"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_ko_fixture  # noqa: E402


def parse_sections(data):
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    shdrs = []
    for i in range(shnum):
        off = shoff + i * shentsize
        shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    shstr = data[shdrs[shstrndx][4]: shdrs[shstrndx][4] + shdrs[shstrndx][5]]
    names = []
    for sh in shdrs:
        n = sh[0]
        end = shstr.find(b"\0", n)
        names.append(shstr[n:end].decode("ascii", "replace"))
    return dict(zip(names, shdrs))


class KoPatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ko-patch-test-"))
        cls.bin = cls.tmp / "ko_patch"
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            raise unittest.SkipTest("no host C compiler")
        subprocess.run(
            [cc, "-O1", "-o", str(cls.bin), str(KO_PATCH)],
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_patch(self, appid: str | None = "10123"):
        inp = self.tmp / "in.ko"
        out = self.tmp / "out.ko"
        syms = self.tmp / "syms.txt"
        out.unlink(missing_ok=True)
        inp.write_bytes(gen_ko_fixture.build_fixture())
        gen_ko_fixture.write_syms(syms)
        env = dict(os.environ)
        if appid is not None:
            env["CVE_KSU_MANAGER_APPID"] = appid
        else:
            env.pop("CVE_KSU_MANAGER_APPID", None)
        result = subprocess.run(
            [str(self.bin), str(inp), str(out), str(syms), "0x1000", gen_ko_fixture.RELEASE],
            capture_output=True,
            text=True,
            env=env,
        )
        return result, out

    def test_patch_success(self):
        result, out = self.run_patch()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOENFORCE=patched count=1", result.stdout)
        self.assertIn("MANAGER_SIGN=patched count=1", result.stdout)
        self.assertIn("MANAGER_APPID=10123", result.stdout)
        self.assertIn("PATCHED=2 MISSING=0", result.stdout)
        self.assertIn("VERMAGIC=padding", result.stdout)
        self.assertTrue(out.exists())

        data = out.read_bytes()
        secs = parse_sections(data)

        text = secs[".text"]
        self.assertEqual(
            struct.unpack_from("<I", data, text[4])[0], 0xD503201F, "setenforce call not NOPed"
        )
        # is_manager_apk must return true: `mov w0, #1`, NOT a NOP. A NOP
        # leaves w0 holding the (aligned) stack address, so the caller's
        # `mov w21, w0; tbz w21, #0` always fails and the manager is
        # never crowned ("Not installed").
        self.assertEqual(
            struct.unpack_from("<I", data, text[4] + 4)[0],
            0x52800020,
            "is_manager_apk call not replaced with mov w0, #1",
        )
        self.assertEqual(
            struct.unpack_from("<I", data, text[4] + 8)[0],
            0x2A0003F5,
            "caller mov w21, w0 must stay untouched",
        )

        rela = secs[".rela.text"]
        r_info = struct.unpack_from("<Q", data, rela[4] + 8)[0]
        self.assertEqual(r_info, 0, "setenforce relocation not cleared")
        r_info2 = struct.unpack_from("<Q", data, rela[4] + 24 + 8)[0]
        self.assertEqual(r_info2, 0, "is_manager_apk relocation not cleared")

        data_sec = secs[".data"]
        self.assertEqual(
            struct.unpack_from("<I", data, data_sec[4])[0], 10123, "appid not written"
        )

        symtab = secs[".symtab"]
        strtab = secs[".strtab"]
        str_data = data[strtab[4]: strtab[4] + strtab[5]]
        nsym = symtab[5] // 24
        found = {}
        for i in range(1, nsym):
            off = symtab[4] + i * 24
            name_off = struct.unpack_from("<I", data, off)[0]
            end = str_data.find(b"\0", name_off)
            name = str_data[name_off:end].decode("ascii", "replace")
            shndx = struct.unpack_from("<H", data, off + 6)[0]
            value = struct.unpack_from("<Q", data, off + 8)[0]
            found[name] = (shndx, value)
        self.assertEqual(found["setenforce"], (0xFFF1, 0x2000))
        self.assertEqual(found["ksu_cred"], (0xFFF1, 0x3000))

        modinfo = secs[".modinfo"]
        blob = data[modinfo[4]: modinfo[4] + modinfo[5]]
        self.assertIn(b"vermagic=" + gen_ko_fixture.RELEASE.encode(), blob)
        self.assertNotIn(b"vermagic=old", blob)

    def test_appid_unset_keeps_old(self):
        result, out = self.run_patch(appid=None)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MANAGER_APPID=unset", result.stdout)
        data = out.read_bytes()
        secs = parse_sections(data)
        data_sec = secs[".data"]
        self.assertEqual(
            struct.unpack_from("<I", data, data_sec[4])[0],
            0xFFFFFFFF,
            "appid changed without env",
        )

    def test_bad_appid_rejected(self):
        result, _ = self.run_patch(appid="0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MANAGER_APPID=bad:0", result.stdout)

    def test_missing_symbol_fails(self):
        inp = self.tmp / "in.ko"
        out = self.tmp / "out.ko"
        syms = self.tmp / "syms.txt"
        out.unlink(missing_ok=True)
        inp.write_bytes(gen_ko_fixture.build_fixture())
        syms.write_text(
            "# format: 1\n# kernel_release: 6.12.69-test\n# symbol_count: 1\nsetenforce 0x1000\n"
        )
        result = subprocess.run(
            [str(self.bin), str(inp), str(out), str(syms), "0x1000", gen_ko_fixture.RELEASE],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        # ksu_cred is the only undefined symbol missing from this syms.
        self.assertIn("ERR=symbols_missing:1", result.stdout)
        self.assertFalse(out.exists(), "half-patched output published")

    def test_release_mismatch_fails(self):
        inp = self.tmp / "in.ko"
        out = self.tmp / "out.ko"
        syms = self.tmp / "syms.txt"
        out.unlink(missing_ok=True)
        inp.write_bytes(gen_ko_fixture.build_fixture())
        syms.write_text(
            "# format: 1\n# kernel_release: 6.1.0-other\n# symbol_count: 2\n"
            "setenforce 0x1000\nksu_cred 0x2000\n"
        )
        result = subprocess.run(
            [str(self.bin), str(inp), str(out), str(syms), "0x1000", gen_ko_fixture.RELEASE],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERR=symbols:syms_release", result.stdout)
        self.assertFalse(out.exists(), "mismatched syms published output")


if __name__ == "__main__":
    unittest.main()
