#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Adversarial tests for the DALegacy stage-2 DRAM/EMI handshake.

The MT6580 bootrom DA answers ``ENABLE_DRAM`` with a byte that is neither the
ACK (0x5A) nor the NACK (0xA5) — it measured ``b"\\x00"``. The stock code only
branches on ACK and NACK, so ``b"\\x00"`` fell through to ``return True``,
reporting "DRAM configured" without ever sending the EMI blob, and the stage-2
upload that followed failed with ``0x07``. These tests lock in the fix: an
unacknowledged EMI response is a failure, not a silent success.

Run from the repo root:

    .venv/bin/python3 -m unittest tests.test_da_legacy_emi -v
"""
import os
import struct
import sys
import types
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from mtkclient.Library.DA.legacy.dalegacy_lib import DALegacy          # noqa: E402

HWCODE = 0x6580


class TestSetStage2ConfigEmi(unittest.TestCase):
    def _inst(self, ret_byte):
        inst = object.__new__(DALegacy)
        inst.info = inst.error = inst.warning = (lambda *a, **k: None)
        inst.Cmd = types.SimpleNamespace(ENABLE_DRAM=b"\xE8")
        inst.Rsp = types.SimpleNamespace(ACK=b"\x5A", NACK=b"\xA5")
        # emi present + non-zero emiver skips the on-disk preloader search and
        # reaches the ENABLE_DRAM handshake directly.
        inst.daconfig = types.SimpleNamespace(emi=b"\x00" * 4, emiver=0x15)
        inst.config = mock.MagicMock()
        inst.config.bmtflag = 0
        inst.config.bmtpartsize = 0
        inst.mtk = types.SimpleNamespace(
            config=types.SimpleNamespace(bromver=0, blver=0),
            port=mock.MagicMock())
        inst.eh = mock.MagicMock()
        # usbread call order for the measured "no dram nand info (0x0)" path:
        #   0xBC3 dram-info-requested, 4 pad, 16 zero draminfo,
        #   0x0 errorval, then the ENABLE_DRAM response byte under test.
        inst.usbread = mock.MagicMock(side_effect=[
            struct.pack(">I", 0xBC3),
            b"\x00" * 4,
            b"\x00" * 16,
            struct.pack(">I", 0x0),
            ret_byte,
        ])
        inst.usbwrite = mock.MagicMock(return_value=True)
        return inst

    def test_zero_emi_response_fails(self):
        # b"\x00" is neither ACK nor NACK: DRAM is not configured, so the
        # function must report failure instead of returning True.
        inst = self._inst(b"\x00")
        with mock.patch("mtkclient.Library.DA.legacy.dalegacy_lib.time.sleep"):
            self.assertFalse(inst.set_stage2_config(HWCODE))

    def test_nack_response_still_raises(self):
        inst = self._inst(b"\xA5")
        with mock.patch("mtkclient.Library.DA.legacy.dalegacy_lib.time.sleep"):
            with self.assertRaises(SystemExit):
                inst.set_stage2_config(HWCODE)

    def test_ack_response_does_not_take_the_failure_branch(self):
        # ACK proceeds into the EMI transfer; it must not be misreported as
        # failure. Feed enough trailing zeros for the full ACK handshake.
        inst = self._inst(b"\x5A")
        inst.usbread = mock.MagicMock(side_effect=[
            struct.pack(">I", 0xBC3),
            b"\x00" * 4,
            b"\x00" * 16,
            struct.pack(">I", 0x0),
            b"\x5A",                       # ENABLE_DRAM ACK
            struct.pack(">I", 0xBC),       # dramlength (emiver 0x15)
            b"\x00\x00",                   # checksum
            struct.pack(">I", 0x0),        # m_ext_ram_ret S_DONE
            b"\x02",                       # m_ext_ram_type DRAM
            b"\x00",                       # m_ext_ram_chip_select CS0
            struct.pack(">Q", 0x80000000), # m_ext_ram_size
        ])
        with mock.patch("mtkclient.Library.DA.legacy.dalegacy_lib.time.sleep"):
            self.assertTrue(inst.set_stage2_config(HWCODE))


if __name__ == "__main__":
    unittest.main()
