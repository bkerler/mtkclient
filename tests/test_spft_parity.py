# Unit tests for the SPFT libflash-parity fixes (RE 2026-11-26).
#
# Evidence: /Volumes/Files-1/begonia-roms/spft-libflash-re-2026-11-26/
# (Ghidra decomp of libflash.1.0.0.so / libsla_challenge.so, 163 files).
#
# Ports under test:
#   1) Port.run_handshake: echo 0x52 'R' on the first byte = boot agent already
#      running ("R"+"EADY") -> flag config.preloader_running, drain 4 tail bytes,
#      retry instead of failing (BootRom::connect @ 0x76570).
#   2) Canonical status gate brom_status_ok(status) = status < 0x1000 replaces
#      the older <= 0xFF / <= 3 / == 0 gates (read/write memory, jump, send,
#      qualify_host all check status < 0x1000 in libflash).
#   3) Preloader.upload_data: device checksum mismatch is a hard failure unless
#      config.force_continue is set (SPFT throws "DA data checksum mismatched").
#
# All USB interaction is mocked; no phone is required or touched.
import unittest
from types import SimpleNamespace

from mtkclient.Library.mtk_preloader import Preloader, brom_status_ok
from mtkclient.Library.Port import Port


class BromStatusOkTest(unittest.TestCase):
    """The canonical gate: success is 0x000-0xFFF, error codes start at 0x1000."""

    def test_zero_and_low_codes_are_ok(self):
        self.assertTrue(brom_status_ok(0))
        self.assertTrue(brom_status_ok(0xFF))
        self.assertTrue(brom_status_ok(0x100))

    def test_up_to_0xfff_is_ok(self):
        self.assertTrue(brom_status_ok(0xFFF))

    def test_0x1000_and_signal_codes_are_errors(self):
        self.assertFalse(brom_status_ok(0x1000))
        self.assertFalse(brom_status_ok(0x1D0D))  # SLA-challenge-needed
        self.assertFalse(brom_status_ok(0x7017))
        self.assertFalse(brom_status_ok(0xFFFF))

    def test_negative_status_is_error(self):
        self.assertFalse(brom_status_ok(-1))


class FakeCdc:
    """Minimal UsbClass stand-in for run_handshake: scripted ep_in responses."""

    def __init__(self, script, pid=0x0003):
        self.script = list(script)
        self.writes = []
        self.pid = pid
        self.EP_OUT = SimpleNamespace(write=self._write)
        self.EP_IN = SimpleNamespace(read=self._read, wMaxPacketSize=512)

    def _write(self, data, timeout=0):
        self.writes.append(bytes(data))
        return len(data)

    def _read(self, size, timeout=0):
        if self.script:
            return self.script.pop(0)
        return b""

    def set_line_coding(self, *args):
        pass

    def setcontrollinestate(self, **kwargs):
        pass


def make_port(script, pid=0x0003):
    port = Port.__new__(Port)
    config = SimpleNamespace(preloader_running=False)
    setattr(port, "mtk", SimpleNamespace(config=config))
    setattr(port, "config", config)
    setattr(port, "cdc", FakeCdc(script, pid=pid))
    setattr(port, "info", lambda *a, **k: None)
    setattr(port, "warning", lambda *a, **k: None)
    setattr(port, "error", lambda *a, **k: None)
    setattr(port, "debug", lambda *a, **k: None)
    return port


START_ECHO = [bytes([~b & 0xFF]) for b in b"\xa0\x0a\x50\x05"]
START_ECHO_SAME = [bytes([b]) for b in b"\xa0\x0a\x50\x05"]


class RunHandshakeReadyBranchTest(unittest.TestCase):
    """0x52 'R' on the first byte -> drain READY, flag session, retry to success."""

    def test_ready_then_normal_ack_succeeds(self):
        script = [b"R", b"EADY", b"", *START_ECHO]
        port = make_port(script)
        self.assertTrue(port.run_handshake())
        self.assertTrue(port.mtk.config.preloader_running)

    def test_ready_branch_does_not_consume_normal_ack(self):
        # 'R' arrives on attempt 0; after drain + flush the ACK bytes must be
        # read in order (the branch must not swallow them as mismatches).
        script = [b"R", b"EADY", b"", b"\x00", *START_ECHO]
        port = make_port(script)
        self.assertTrue(port.run_handshake())
        # Flush consumed exactly one item (the b"\x00" filler), then the 4 ACKs.
        self.assertEqual(len(port.cdc.script), 0)

    def test_same_byte_echo_usb_class_succeeds(self):
        # PR #264 (MT6768, 0e8d:0003): BROM over USB CDC echoes the same byte,
        # not the UART complement. Merged from #264 into the SPFT-parity loop.
        port = make_port(list(START_ECHO_SAME))
        self.assertTrue(port.run_handshake())
        self.assertFalse(port.mtk.config.preloader_running)

    def test_pure_mismatch_still_fails_and_sets_no_flag(self):
        port = make_port([b"\xff"] * 32)
        self.assertFalse(port.run_handshake())
        self.assertFalse(port.mtk.config.preloader_running)

    def test_ready_flag_set_only_once(self):
        infos = []

        def info(msg, *a, **k):
            infos.append(msg)

        script = [b"R", b"EADY", b"", b"R", b"EADY", b"", *START_ECHO]
        port = make_port(script)
        port.info = info
        self.assertTrue(port.run_handshake())
        ready_logs = [m for m in infos if "Boot agent already running" in str(m)]
        self.assertEqual(len(ready_logs), 1)

    def test_flag_resets_at_start_of_each_handshake(self):
        script = [b"R", b"EADY", b"", *START_ECHO]
        port = make_port(script)
        self.assertTrue(port.run_handshake())
        self.assertTrue(port.mtk.config.preloader_running)
        # Device rebooted mid-process: the next session is pure BROM again.
        port.cdc.script = [b"\xff"] * 8
        self.assertFalse(port.run_handshake())
        self.assertFalse(port.mtk.config.preloader_running)


def make_preloader(config_overrides=None):
    """Preloader built via __new__ with only the seams upload_data/read touch."""
    inst = Preloader.__new__(Preloader)
    config = SimpleNamespace(
        hwcode=0x813,
        tr=lambda s: s,
        set_gui_status=lambda s: None,
        force_continue=False,
    )
    if config_overrides:
        for key, value in config_overrides.items():
            setattr(config, key, value)
    setattr(inst, "config", config)
    setattr(inst, "eh", SimpleNamespace(status=lambda s: f"status {hex(s)}"))
    setattr(inst, "mtk", SimpleNamespace(
        port=SimpleNamespace(cdc=SimpleNamespace(EP_IN=SimpleNamespace(wMaxPacketSize=512)))))
    errors = []
    warnings = []
    setattr(inst, "error", lambda msg: errors.append(str(msg)))
    setattr(inst, "warning", lambda msg: warnings.append(str(msg)))
    setattr(inst, "info", lambda msg: None)
    setattr(inst, "usbwrite", lambda data: True)
    setattr(inst, "_errors", errors)
    setattr(inst, "_warnings", warnings)
    return inst


class UploadDataChecksumHardFailTest(unittest.TestCase):
    """Device checksum mismatch aborts by default (SPFT parity), continues on opt-in."""

    def make_upload(self, checksum, status):
        inst = make_preloader()
        setattr(inst, "rword", lambda n=1: (checksum, status))
        return inst

    def test_mismatch_aborts_by_default(self):
        inst = self.make_upload(checksum=0x1234, status=0)
        self.assertFalse(inst.upload_data(b"\x00" * 16, gen_chksum=0xABCD))
        self.assertTrue(any("Checksum of upload doesn't match" in e for e in inst._errors))

    def test_mismatch_continues_only_with_force_continue(self):
        inst = self.make_upload(checksum=0x1234, status=0)
        inst.config.force_continue = True
        self.assertTrue(inst.upload_data(b"\x00" * 16, gen_chksum=0xABCD))
        self.assertTrue(any("force-continue" in w for w in inst._warnings))

    def test_matching_checksum_still_succeeds(self):
        inst = self.make_upload(checksum=0xABCD, status=0)
        self.assertTrue(inst.upload_data(b"\x00" * 16, gen_chksum=0xABCD))

    def test_device_zero_checksum_still_tolerated(self):
        # Legacy guard: some devices report 0 -> not treated as a mismatch.
        inst = self.make_upload(checksum=0, status=0)
        self.assertTrue(inst.upload_data(b"\x00" * 16, gen_chksum=0xABCD))


class CanonicalStatusThresholdTest(unittest.TestCase):
    """Intermediate statuses 0x100-0xFFF must no longer be rejected (SPFT parity)."""

    def make_read(self, status):
        inst = make_preloader()
        setattr(inst, "echo", lambda data: True)
        setattr(inst, "rword", lambda *a, **k: status)
        setattr(inst, "rdword", lambda dwords=1, direct=False: [0xDEADBEEF])
        setattr(inst, "usbread", lambda n: b"\x00\x00")  # status2 == 0
        return inst

    def test_read_accepts_status_0x500(self):
        inst = self.make_read(0x500)
        self.assertEqual(inst.read32(0x1000, 1), [0xDEADBEEF])

    def test_read_accepts_status_0xfff(self):
        inst = self.make_read(0xFFF)
        self.assertEqual(inst.read32(0x1000, 1), [0xDEADBEEF])

    def test_read_rejects_status_0x1000(self):
        inst = self.make_read(0x1000)
        self.assertEqual(inst.read32(0x1000, 1), [])

    def make_write(self, status):
        inst = make_preloader()
        setattr(inst, "echo", lambda data: True)
        setattr(inst, "rword", lambda *a, **k: status)
        return inst

    def test_write_accepts_status_0x500(self):
        inst = self.make_write(0x500)
        self.assertTrue(inst.write32(0x1000, [0x1]))

    def test_write_rejects_status_0x1000(self):
        inst = self.make_write(0x1000)
        self.assertFalse(inst.write32(0x1000, [0x1]))


