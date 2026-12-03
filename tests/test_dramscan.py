# Unit tests for the host-side DRAM scan (`mtk da dramscan`).
#
# The fake DA connection follows the FakeCdc pattern of tests/test_spft_parity.py:
# a minimal stand-in with scripted behaviour that records everything written,
# no phone and no USB involved. The seam consumed by the scanner is the
# extension-level readmem/writemem pair (mtkclient/Library/DA/*/extension/),
# so the fake exposes exactly those callables, backed by an in-memory DRAM
# image, in both return shapes seen in the wild: xflash-style (int / list of
# ints) and legacy-style (int / bytes).
#
# Safety property under test: the scanner only ever touches DRAM through
# memwrite; every test would fail if a write escaped the DRAM window.
import subprocess
import sys
import unittest
from pathlib import Path

from mtkclient.Library.DA.dramscan import DramScanner

DRAM_BASE = 0x40000000


class FakeDaMemory:
    """In-memory DRAM behind extension-style readmem/writemem callables."""

    def __init__(self, dram_base=DRAM_BASE, dram_size=0x100000, style="xflash"):
        self.dram_base = dram_base
        self.mem = bytearray(dram_size)
        self.style = style                # "xflash" -> int/list, "legacy" -> int/bytes
        self.writes = []                  # (addr, data bytes) as sent to memwrite
        self.read_calls = 0
        self.fault_addr = None            # absolute address; one byte flipped on readback
        self.fault_xor = 0
        self.interrupt_after_reads = None  # raise KeyboardInterrupt after N readmem calls
        self.fail_reads = False           # emulate DA read failure (empty result)
        self.fail_writes = False          # emulate writemem returning False

    def readmem(self, addr, dwords=1):
        self.read_calls += 1
        if self.interrupt_after_reads is not None and self.read_calls > self.interrupt_after_reads:
            raise KeyboardInterrupt("simulated Ctrl-C")
        off = addr - self.dram_base
        if off < 0 or off + dwords * 4 > len(self.mem):
            raise ValueError(f"read outside fake DRAM: {hex(addr)}")
        data = bytes(self.mem[off:off + dwords * 4])
        if self.fail_reads:
            return b""
        if self.fault_addr is not None:
            foff = self.fault_addr - self.dram_base
            if off <= foff < off + len(data):
                data = bytearray(data)
                data[foff - off] ^= self.fault_xor & 0xFF
                data = bytes(data)
        if dwords == 1:
            return int.from_bytes(data, "little")
        if self.style == "legacy":
            return data
        return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]

    def writemem(self, addr, data):
        data = bytes(data)
        self.writes.append((addr, data))
        if self.fail_writes:
            return False
        off = addr - self.dram_base
        if off < 0 or off + len(data) > len(self.mem):
            raise ValueError(f"write outside fake DRAM: {hex(addr)}")
        self.mem[off:off + len(data)] = data
        return True


def make_scanner(fake, pattern="both", chunk=0x1000, log=None):
    info, warning, error = (log if log is not None else (lambda msg: None,) * 3)
    return DramScanner(memread=fake.readmem, memwrite=fake.writemem,
                       info=info, warning=warning, error=error,
                       pattern=pattern, chunk=chunk)


class DramScanDefaultsTest(unittest.TestCase):
    """The documented defaults are part of the CLI contract."""

    def test_documented_defaults(self):
        self.assertEqual(DramScanner.DEFAULT_START, 0x40000000)
        self.assertEqual(DramScanner.DEFAULT_LENGTH, 0x4000000)  # first 64MB
        self.assertEqual(DramScanner.DEFAULT_CHUNK, 0x1000)
        self.assertEqual(DramScanner.FIXED_WORD, 0x55AA55AA)
        self.assertEqual(DramScanner.FIXED_WORD_INV,
                         (~DramScanner.FIXED_WORD) & 0xFFFFFFFF)


class DramScanHappyPathTest(unittest.TestCase):
    def test_two_chunks_pass_and_progress_logged(self):
        fake = FakeDaMemory(dram_size=0x4000)
        infos = []
        scanner = make_scanner(fake, pattern="both", chunk=0x1000,
                               log=(infos.append, lambda msg: None, lambda msg: None))
        res = scanner.scan(DRAM_BASE, 0x2000)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.tested, 0x2000)
        self.assertEqual(res.chunks_done, 2)
        bases = {addr for addr, _ in fake.writes}
        self.assertEqual(bases, {DRAM_BASE, DRAM_BASE + 0x1000})
        # progress log mentions the chunks it walked
        self.assertTrue(any(hex(DRAM_BASE + 0x1000) in msg for msg in infos),
                        msg=f"no progress line in {infos}")


class DramScanMismatchReportTest(unittest.TestCase):
    def test_first_mismatch_reported_with_address_and_pattern(self):
        fake = FakeDaMemory(dram_size=0x4000)
        fake.fault_addr = DRAM_BASE + 0x1204   # second chunk, first dword
        fake.fault_xor = 0x01
        scanner = make_scanner(fake, pattern="both", chunk=0x1000)
        res = scanner.scan(DRAM_BASE, 0x2000)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.addr, DRAM_BASE + 0x1204)
        # the fixed phase runs first, so the first hit is the fixed pattern
        self.assertEqual(res.pattern, "fixed")
        self.assertEqual(res.expected, 0x55AA55AA)
        self.assertEqual(res.actual, 0x55AA55AA ^ 0x01)

    def test_mismatch_in_inverted_phase_reports_inversion(self):
        fake = FakeDaMemory(dram_size=0x4000)
        # fault only visible on the second readback of the first chunk:
        # flip the byte only when the readback data equals the inverted fill.
        original_readmem = fake.readmem

        def flip_on_inversion(addr, dwords=1):
            data = original_readmem(addr, dwords)
            # only corrupt once the inverted pattern was written
            dword = int.from_bytes(bytes(fake.mem[addr - fake.dram_base:
                                               addr - fake.dram_base + 4]), "little")
            if dword == DramScanner.FIXED_WORD_INV:
                fake.fault_addr = addr
                fake.fault_xor = 0x80
                data = original_readmem(addr, dwords)
                fake.fault_addr = None
            return data

        fake.readmem = flip_on_inversion
        scanner = make_scanner(fake, pattern="fixed", chunk=0x1000)
        res = scanner.scan(DRAM_BASE, 0x1000)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.pattern, "fixed-inverted")
        self.assertEqual(res.expected, scanner.FIXED_WORD_INV)
        self.assertEqual(res.actual, scanner.FIXED_WORD_INV ^ 0x80)


class DramScanChunkBoundaryTest(unittest.TestCase):
    def test_uneven_tail_chunk_covers_range_exactly(self):
        fake = FakeDaMemory(dram_size=0x8000)
        chunk, length = 0x400, 0x1300
        scanner = make_scanner(fake, pattern="both", chunk=chunk)
        res = scanner.scan(DRAM_BASE, length)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.chunks_done, 5)  # ceil(0x1300 / 0x400)
        bases = sorted({addr for addr, _ in fake.writes})
        self.assertEqual(bases, [DRAM_BASE + i * chunk for i in range(5)])
        end = DRAM_BASE + length
        for addr, data in fake.writes:
            self.assertLessEqual(addr + len(data), end)  # never writes past the range

    def test_non_dword_multiple_is_rounded(self):
        fake = FakeDaMemory(dram_size=0x8000)
        scanner = make_scanner(fake, pattern="fixed", chunk=0x403)
        res = scanner.scan(DRAM_BASE, 0x1002)
        self.assertEqual(res.status, "PASS")
        # 0x403 -> 0x400 (chunk), 0x1002 -> 0x1000 (length): dword granularity
        self.assertEqual(res.tested, 0x1000)
        self.assertEqual(res.chunks_done, 4)


class DramScanWalkingPatternTest(unittest.TestCase):
    def test_walking_bit_per_dword_position(self):
        fake = FakeDaMemory(dram_size=0x2000)
        scanner = make_scanner(fake, pattern="walking", chunk=0x40)
        res = scanner.scan(DRAM_BASE, 0x100)
        self.assertEqual(res.status, "PASS")
        dwords_per_chunk = 0x40 // 4
        for i in range(0x100 // 4):
            word = int.from_bytes(fake.mem[i * 4:(i + 1) * 4], "little")
            # the walk runs per chunk: dword k of a chunk carries bit k % 32
            self.assertEqual(word, 1 << ((i % dwords_per_chunk) % 32), msg=f"dword {i}")
        for addr, data in fake.writes:
            for j in range(0, len(data), 4):
                self.assertNotEqual(int.from_bytes(data[j:j + 4], "little"),
                                    scanner.FIXED_WORD)


class DramScanInterruptTest(unittest.TestCase):
    def test_keyboard_interrupt_aborts_cleanly(self):
        fake = FakeDaMemory(dram_size=0x8000)
        # per chunk with pattern=both the scanner issues 3 verify reads
        # (fixed, fixed-inverted, walking); abort inside chunk 1.
        fake.interrupt_after_reads = 4
        scanner = make_scanner(fake, pattern="both", chunk=0x1000)
        res = scanner.scan(DRAM_BASE, 0x3000)  # must not raise
        self.assertEqual(res.status, "ABORTED")
        self.assertEqual(res.addr, DRAM_BASE + 0x1000)  # chunk being tested
        self.assertEqual(res.chunks_done, 1)


class DramScanDeviceErrorsTest(unittest.TestCase):
    def test_read_failure_is_reported_as_fail(self):
        fake = FakeDaMemory(dram_size=0x2000)
        fake.fail_reads = True
        scanner = make_scanner(fake)
        res = scanner.scan(DRAM_BASE, 0x1000)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.addr, DRAM_BASE)

    def test_write_failure_is_reported_as_fail(self):
        fake = FakeDaMemory(dram_size=0x2000)
        fake.fail_writes = True
        scanner = make_scanner(fake)
        res = scanner.scan(DRAM_BASE, 0x1000)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.addr, DRAM_BASE)


class DramScanReadShapesTest(unittest.TestCase):
    def test_xflash_and_legacy_readmem_shapes_both_pass(self):
        for style in ("xflash", "legacy"):
            fake = FakeDaMemory(dram_size=0x2000, style=style)
            scanner = make_scanner(fake, pattern="both", chunk=0x1000)
            res = scanner.scan(DRAM_BASE, 0x2000)
            self.assertEqual(res.status, "PASS", msg=f"style={style}")


class DramScanCliArgsTest(unittest.TestCase):
    """`mtk da dramscan` wiring: help works, bad pattern is rejected."""

    def test_cli_help_lists_options(self):
        repo = Path(__file__).resolve().parents[1]
        r = subprocess.run([sys.executable, "mtk.py", "da", "dramscan", "--help"],
                           cwd=repo, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0)
        for opt in ("--start", "--length", "--pattern", "--chunk"):
            self.assertIn(opt, r.stdout)

    def test_cli_rejects_unknown_pattern(self):
        repo = Path(__file__).resolve().parents[1]
        r = subprocess.run([sys.executable, "mtk.py", "da", "dramscan",
                            "--pattern", "bogus"],
                           cwd=repo, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("invalid choice", (r.stderr or "") + (r.stdout or ""))


if __name__ == "__main__":
    unittest.main()
