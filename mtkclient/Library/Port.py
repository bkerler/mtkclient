#!/usr/bin/python3
# -*- coding: utf-8 -*-
# (c) B.Kerler 2018-2026 GPLv3 License
import os
import sys
import logging
import time
from binascii import hexlify
from struct import pack
from mtkclient.Library.gui_utils import LogBase, logsetup
from mtkclient.Library.Connection.usblib import UsbClass
from mtkclient.Library.Connection.seriallib import SerialClass


class Port(metaclass=LogBase):
    class DeviceClass:
        vid = 0
        pid = 0

        def __init__(self, vid, pid):
            self.vid = vid
            self.pid = pid

    def __init__(self, mtk, portconfig, serialportname: str = None, loglevel=logging.INFO):
        self.__logger, self.info, self.debug, self.warning, self.error = logsetup(self, self.__logger,
                                                                                  loglevel, mtk.config.gui)
        self.config = mtk.config
        self.mtk = mtk
        self.serialportname = None
        if serialportname is not None and serialportname != "":
            self.cdc = SerialClass(portconfig=portconfig, loglevel=loglevel, devclass=10)
            self.cdc.setportname(serialportname)
        else:
            self.cdc = UsbClass(portconfig=portconfig, loglevel=loglevel, devclass=10)
        self.usbread = self.cdc.usbread
        self.usbwrite = self.cdc.usbwrite
        self.close = self.cdc.close
        self.rdword = self.cdc.rdword
        self.rword = self.cdc.rword
        self.rbyte = self.cdc.rbyte
        self.detectusbdevices = self.cdc.detectdevices
        self.usbreadwrite = self.cdc.usbreadwrite

        if loglevel == logging.DEBUG:
            logfilename = os.path.join("logs", "log.txt")
            fh = logging.FileHandler(logfilename, encoding='utf-8')
            self.__logger.addHandler(fh)
            self.__logger.setLevel(logging.DEBUG)
        else:
            self.__logger.setLevel(logging.INFO)

    def wait_for_device(self, max_attempts=300, interval=2, wait=True):
        # Retry loop - wait for the device to be plugged in (BROM) instead of failing immediately
        for attempt in range(max_attempts):
            try:
                self.cdc.connected = self.cdc.connect()
            except Exception as err:
                self.warning(f"USB enumeration error: {str(err)} - retrying...")
                self.cdc.connected = False
            if self.cdc.connected:
                return True
            if not wait:
                return False
            if attempt == 0:
                self.info("Waiting for device... plug the powered-off phone with USB cable (BROM mode)")
            elif attempt % 15 == 0:
                self.info(f"Still waiting for device... ({attempt * interval}s elapsed)")
            time.sleep(interval)
        return False

    def run_serial_handshake(self):
        try:  # Support for serial port where ep_out is unknown
            if hasattr(self.cdc, 'ep_out'):
                ep_out = self.cdc.EP_OUT.write
                # maxinsize = self.cdc.ep_in.wMaxPacketSize
            else:
                ep_out = self.cdc.write
        except Exception:
            ep_out = self.cdc.write
        try:
            if hasattr(self.cdc, 'ep_in'):
                ep_in = self.cdc.EP_IN.read
            else:
                ep_in = self.cdc.read
        except Exception:
            ep_in = self.cdc.read

        i = 0
        startcmd = b"\xa0\x0a\x50\x05"  # 5F F5 AF FA
        length = len(startcmd)
        try:
            while i < length:
                if ep_out(int.to_bytes(startcmd[i], 1, 'little')):
                    v = ep_in(1, timeout=20)  # Do not wait 1 sec, bootloader is only active for 0.3 sec.
                    if len(v) == 1 and v[0] == ~(startcmd[i]) & 0xFF:
                        i += 1
                    else:
                        i = 0
            self.info("Device detected :)")
            return True
        except Exception as serr:
            self.debug(str(serr))
            time.sleep(0.005)
        return False

    def serial_handshake(self, maxtries=None, loop=0):
        counter = 0
        if not self.cdc.connected:
            self.wait_for_device(max_attempts=1, wait=False)
        while 1:  # Workaround for serial port
            try:
                if not self.cdc.connected:
                    self.wait_for_device(max_attempts=1, wait=False)
                if maxtries is not None and counter == maxtries:
                    break
                counter += 1
                # self.cdc.connected = self.cdc.connect()
                if self.cdc.connected and self.run_serial_handshake():
                    self.info("Handshake successful.")
                    return True
                else:
                    if loop == 5:
                        sys.stdout.write('\n')
                        self.info("Hint:\n\nPower off the phone before connecting.\n" +
                                  "For brom mode, press and hold vol up, vol dwn, or all hw buttons and " +
                                  "connect usb.\n" +
                                  "For preloader mode, don't press any hw button and connect usb.\n"
                                  "If it is already connected and on, hold power for 10 seconds to reset.\n")
                        sys.stdout.write('\n')
                    if loop >= 10:
                        sys.stdout.write('.')
                    if loop >= 20:
                        sys.stdout.write('\n')
                        loop = 0
                    loop += 1
                    time.sleep(0.1)
                    sys.stdout.flush()

            except Exception as serr:
                print(f"Handshake: {str(serr)}")
                if "access denied" in str(serr):
                    self.warning(str(serr))
                self.debug(str(serr))
                pass
        return False

    def run_handshake(self, retries=5):
        # Fresh decision per handshake: a previous handshake in this process may
        # have detected preloader mode; after a device reset we are back in BROM.
        self.mtk.config.preloader_running = False
        try:
            ep_out = self.cdc.EP_OUT.write
            ep_in = self.cdc.EP_IN.read
            maxinsize = self.cdc.EP_IN.wMaxPacketSize
        except (OSError, AttributeError) as err:
            # Endpoints missing: device vanished between connect() and now (bootloop reset)
            self.warning(f"Handshake setup failed (endpoints missing - device gone?): {err}")
            return False

        self.cdc.set_line_coding(921600, 0, 8, 1)
        self.cdc.setcontrollinestate(rts=True)

        startcmd = b"\xa0\x0a\x50\x05"

        brom_pids = [0x3, 0xF200, 0xD1E9, 0xD1E2, 0xD1EC, 0xD1DD]
        if self.cdc.pid not in brom_pids:
            try:
                ep_out(b"\xa0")  # Send first byte separately if needed
            except OSError as err:
                # First sync write failed: device already gone (USB reset / bootloop window closed)
                self.warning(f"Initial sync byte write failed (device gone?): {err}")
                return False

        for attempt in range(retries):
            try:
                for byte in startcmd:
                    written = ep_out(bytes([byte]), timeout=500)  # Explicit timeout
                    if written != 1:
                        raise ValueError("Write failed")

                    # Read exactly 1 echo byte (fastest)
                    echo = ep_in(1, timeout=500)
                    if len(echo) == 1 and byte == startcmd[0] and echo[0] == 0x52:
                        # SPFT BootRom::connect @ 0x76570 (boot_rom.cpp:114): first echo
                        # 0x52 'R' means a boot agent (preloader/DA) is already running
                        # and answered "R"+"EADY"; SPFT reads the 4 tail bytes, flags the
                        # session and re-runs the handshake bytes instead of failing.
                        tail = b""
                        try:
                            tail = ep_in(4, timeout=500)
                        except Exception:
                            pass
                        if not self.mtk.config.preloader_running:
                            self.mtk.config.preloader_running = True
                            agent = (b"R" + tail).decode("ascii", "replace")
                            self.info(f"Boot agent already running ({agent!r}) - preloader mode")
                        # Drain any stale bytes behind "READY" so the retry reads
                        # the fresh ACK echoes in order (SPFT re-runs the
                        # handshake bytes against a clean buffer).
                        for _ in range(64):
                            try:
                                if not ep_in(maxinsize, timeout=50):
                                    break
                            except Exception:
                                break
                        break  # flush below, then retry the handshake bytes
                    # Echo class: complement (classic UART-style BROM) or same-byte
                    # (observed on MT6768/0e8d:0003 over USB CDC, PR #264).
                    if len(echo) != 1 or echo[0] not in (~byte & 0xFF, byte):
                        raise ValueError(f"Echo mismatch: got {echo!r}, expected "
                                         f"{~byte & 0xFF:02x} or {byte:02x}")

                else:
                    # Loop completed all 4 bytes: the per-byte gate above is the
                    # authoritative check — each echo must be the complement
                    # (UART class) or the byte itself (USB CDC class, PR #264).
                    # No aggregate expected-echo compare: it would reject valid
                    # mixed-class echoes (#452/#433: 0xA0 instead of 0x5F on
                    # individual bytes). A READY-branch break lands here as
                    # "not completed" and falls through to the retry below.
                    self.info("Device detected :)")
                    return True

            except Exception as e:  # Includes USBError, timeout, pipe error
                self.debug(f"Handshake attempt {attempt + 1} failed: {e}")
                time.sleep(0.01)  # Short backoff

            # Optional: flush input buffer before retry. With a boot agent
            # already running (preloader mode) the buffer was drained at the
            # 0x52 'R' branch; a blind flush here would eat live ACK bytes.
            if not self.mtk.config.preloader_running:
                try:
                    ep_in(maxinsize, timeout=50)  # Discard any stale data
                except:
                    pass

        self.info("Handshake failed after retries")
        return False

    def handshake(self, maxtries=None, loop=0):
        counter = 0

        while not self.cdc.connected:
            try:
                if maxtries is not None and counter == maxtries:
                    break
                counter += 1
                if self.wait_for_device(max_attempts=1, wait=False) and self.run_handshake():
                    return True
                else:
                    if loop == 5:
                        sys.stdout.write('\n')
                        self.info("Hint:\n\nPower off the phone before connecting.\n" +
                                  "For brom mode, press and hold vol up, vol dwn, or all hw buttons and " +
                                  "connect usb.\n" +
                                  "For preloader mode, don't press any hw button and connect usb.\n"
                                  "If it is already connected and on, hold power for 10 seconds to reset.\n")
                        sys.stdout.write('\n')
                    if loop >= 10:
                        sys.stdout.write('.')
                    if loop >= 20:
                        sys.stdout.write('\n')
                        loop = 0
                    loop += 1
                    time.sleep(0.3)
                    sys.stdout.flush()

            except Exception as serr:
                if "access denied" in str(serr):
                    self.warning(str(serr))
                self.debug(str(serr))
                pass
        return False

    def mtk_cmd(self, value, bytestoread=0, nocmd=False):
        resp = b""
        dlen = len(value)
        wr = self.usbwrite(value)
        time.sleep(0.05)
        if wr:
            if nocmd:
                cmdrsp = self.usbread(bytestoread)
                return cmdrsp
            else:
                cmdrsp = self.usbread(dlen)
                if cmdrsp[0] is not value[0]:
                    self.error(f"Cmd error :{hexlify(cmdrsp).decode('utf-8')}")
                    return -1
                if bytestoread > 0:
                    resp = self.usbread(bytestoread)
                return resp
        else:
            self.warning(f"Couldn't send :{hexlify(value).decode('utf-8')}")
            return resp

    def echo(self, data):
        if isinstance(data, int):
            data = pack(">I", data)
        if isinstance(data, bytes):
            data = [data]
        for val in data:
            self.usbwrite(val)
            tmp = self.usbread(len(val), maxtimeout=0)
            # print(hexlify(tmp))
            if val != tmp:
                return False
        return True
