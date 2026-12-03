#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# (c) Daniel Kamyshan 2026
# Licensed under GPLv3 License
#
# Host-side DRAM cell test over the existing DA memory-access primitives.
#
# Why: the documented SPFT RAM-test flows in mtkclient depend on DA-side
# support - the legacy MEMORY_TEST_CMD (0xFE, dalegacy_lib/memtest.py) and the
# xml DA CMD:RAM-TEST (mtk_daloader.ram_test). Both fail on DAs that do not
# implement them. This module is the documented fallback: it re-uses the plain
# memory read/write primitives every DA already exposes (readmem/writemem of
# mtkclient/Library/DA/legacy/extension/legacy.py,
# xflash/extension/xflash.py and xmlflash/extension/v6.py) and runs the
# classic write/verify cell test host-side. The DA protocol is not duplicated:
# the scanner only calls the two extension callables.
#
# Safety: the only device-side effect is volatile DRAM writes through memwrite
# (extension writemem -> DA write-memory commands). No flash primitive
# (readflash/writeflash/formatflash) is used or imported here, and the default
# range starts at the DRAM base 0x40000000, never at a storage address.
#
# Test phases per chunk (compare-by-chunk, abort on first mismatch):
#   fixed          - fill with 0x55AA55AA, read back, verify
#   fixed-inverted - fill with 0xAA55AA55 (inversion), read back, verify
#   walking        - fill dword i with 1 << (i % 32), read back, verify
# `--pattern both` (default) runs all three; walking/fixed select one lane.
class DramScanResult:
    """Outcome of a scan: PASS / FAIL / ABORTED with first-mismatch details."""

    def __init__(self):
        self.status = "PASS"
        self.addr = None        # first mismatch address or abort position
        self.pattern = None     # phase name of the first mismatch
        self.expected = None
        self.actual = None
        self.tested = 0         # bytes verified
        self.chunks_done = 0
        self.message = ""

    def __str__(self):
        if self.status == "PASS":
            return (f"PASS: {hex(self.tested)} bytes verified in "
                    f"{self.chunks_done} chunks")
        where = f" at 0x{self.addr:08X}" if self.addr is not None else ""
        detail = ""
        if self.status == "FAIL" and self.addr is not None:
            detail = (f" [pattern {self.pattern}: expected 0x{self.expected:08X}, "
                      f"read 0x{self.actual:08X}]")
        return f"{self.status}{where}: {self.message}{detail}"


class DramScanner:
    DEFAULT_START = 0x40000000     # DRAM base
    DEFAULT_LENGTH = 0x4000000     # first 64MB
    DEFAULT_CHUNK = 0x1000         # small chunks: one memwrite/memread pair each
    FIXED_WORD = 0x55AA55AA
    FIXED_WORD_INV = 0xAA55AA55

    PHASE_FIXED = "fixed"
    PHASE_FIXED_INV = "fixed-inverted"
    PHASE_WALKING = "walking"
    PATTERNS = ("both", "walking", "fixed")

    def __init__(self, memread, memwrite, info=None, warning=None, error=None,
                 pattern="both", chunk=DEFAULT_CHUNK):
        if pattern not in self.PATTERNS:
            raise ValueError(f"Unknown pattern {pattern!r}, expected one of {self.PATTERNS}")
        self.memread = memread
        self.memwrite = memwrite
        self.info = info if info is not None else (lambda msg: None)
        self.warning = warning if warning is not None else (lambda msg: None)
        self.error = error if error is not None else (lambda msg: None)
        self.pattern = pattern
        self.chunk = self._round_down(max(int(chunk), 4))

    @staticmethod
    def _round_down(value):
        return value - (value % 4)

    def _phases(self):
        """Yield (phase name, fill word or None for per-dword walking)."""
        if self.pattern in ("both", "fixed"):
            yield self.PHASE_FIXED, self.FIXED_WORD
            yield self.PHASE_FIXED_INV, self.FIXED_WORD_INV
        if self.pattern in ("both", "walking"):
            yield self.PHASE_WALKING, None

    @staticmethod
    def _fill_bytes(word, dwords):
        if word is None:  # walking: dword i carries bit i % 32
            return b"".join(int.to_bytes(1 << (i % 32), 4, "little")
                            for i in range(dwords))
        return int.to_bytes(word, 4, "little") * dwords

    def _read_chunk(self, addr, dwords):
        """Normalize the extension readmem result shapes to bytes (or None)."""
        res = self.memread(addr, dwords)
        if res is None or res == b"":
            return None
        if isinstance(res, int):
            return int.to_bytes(res & 0xFFFFFFFF, 4, "little")
        if isinstance(res, (bytes, bytearray)):
            return bytes(res)
        try:
            return b"".join(int.to_bytes(int(v) & 0xFFFFFFFF, 4, "little") for v in res)
        except (TypeError, ValueError):
            return None

    def _verify_chunk(self, chunk_addr, expected, phase, result):
        dwords = len(expected) // 4
        readback = self._read_chunk(chunk_addr, dwords)
        if readback is None or len(readback) < len(expected):
            result.status = "FAIL"
            result.addr = chunk_addr
            result.pattern = phase
            result.message = "read failed: DA returned no/incomplete data"
            self.error(f"DRAM scan FAIL at 0x{chunk_addr:08X} [{phase}]: {result.message}")
            return False
        for i in range(dwords):
            exp = int.from_bytes(expected[i * 4:i * 4 + 4], "little")
            act = int.from_bytes(readback[i * 4:i * 4 + 4], "little")
            if exp != act:
                result.status = "FAIL"
                result.addr = chunk_addr + i * 4
                result.pattern = phase
                result.expected = exp
                result.actual = act
                self.error(f"DRAM scan FAIL at 0x{result.addr:08X} [{phase}]: "
                           f"expected 0x{exp:08X}, read 0x{act:08X}")
                return False
        return True

    def scan(self, start=DEFAULT_START, length=DEFAULT_LENGTH):
        result = DramScanResult()
        length = self._round_down(int(length))
        if length <= 0:
            result.status = "FAIL"
            result.message = "nothing to test: length rounds down to zero"
            self.error(f"DRAM scan {result.message}")
            return result
        if self._round_down(int(start)) != int(start):
            self.warning(f"DRAM scan start 0x{int(start):08X} is not dword-aligned")
        total_chunks = (length + self.chunk - 1) // self.chunk
        log_every = max(1, total_chunks // 50)
        chunk = self.chunk
        pos = 0
        while pos < length:
            chunk_addr = int(start) + pos
            chunk_len = min(chunk, length - pos)
            dwords = chunk_len // 4
            try:
                for phase, word in self._phases():
                    fill = self._fill_bytes(word, dwords)
                    if not self.memwrite(chunk_addr, fill):
                        result.status = "FAIL"
                        result.addr = chunk_addr
                        result.pattern = phase
                        result.message = "write failed: memwrite returned False"
                        self.error(f"DRAM scan FAIL at 0x{chunk_addr:08X} "
                                   f"[{phase}]: {result.message}")
                        return result
                    if not self._verify_chunk(chunk_addr, fill, phase, result):
                        return result
            except KeyboardInterrupt:
                result.status = "ABORTED"
                result.addr = chunk_addr
                result.message = "interrupted by user"
                self.warning(f"DRAM scan ABORTED at 0x{chunk_addr:08X} "
                             f"after {result.chunks_done} chunks "
                             f"({hex(result.tested)} bytes verified)")
                return result
            result.tested += chunk_len
            result.chunks_done += 1
            done = result.chunks_done
            if done % log_every == 0 or done == total_chunks:
                self.info(f"DRAM scan [{done * 100 // total_chunks:3d}%] "
                          f"at 0x{chunk_addr:08X} ({done}/{total_chunks} chunks)")
            pos += chunk_len
        self.info(f"DRAM scan PASS: {hex(result.tested)} bytes verified in "
                  f"{result.chunks_done} chunks, pattern {self.pattern}")
        return result
