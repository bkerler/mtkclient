#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Adversarial unit tests for the mtkclient serial (VCOM / CDC-ACM) path.

Two faults fixed here, both in SerialClass:

* ``read(1)`` clamped its requested length down to ``in_waiting`` whenever the
  ``xmlread`` flag was set, so it returned ``b""`` the instant no byte was
  buffered yet instead of waiting up to ``timeout`` for the reply.  The serial
  handshake and every command echo therefore raced the device and failed before
  the echo had a chance to arrive.
* ``set_line_coding`` wrote ``self.device.stopbbits`` instead of
  ``self.device.stopbits``, so the stop-bit setting was silently dropped and
  the default was left in place.

Run from the repo root:

    .venv/bin/python3 -m unittest tests.test_serial_path -v
"""
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from mtkclient.Library.Connection.seriallib import SerialClass             # noqa: E402


class EchoingDevice:
    """pyserial-shaped device whose byte arrives only when it is actually read.

    in_waiting is 0 at the moment the host checks it (the echo has not been
    buffered yet), but read(n) returns the queued echo - exactly the situation
    after a handshake write, where the reply lands a moment later."""

    def __init__(self):
        self.timeout = 0
        self.queue = [0x5F]

    @property
    def in_waiting(self):
        return 0

    def read(self, n):
        if self.queue:
            return bytes(self.queue[:n])
        return b""


class FakeSerialDevice:
    """pyserial-shaped object for the set_line_coding test."""

    def __init__(self):
        self.baudrate = None
        self.parity = None
        self.stopbits = None
        self.bytesize = None
        self.rts = None
        self.dtr = None


class TestSetLineCoding(unittest.TestCase):
    def test_sets_stopbits(self):
        cdc = SerialClass(loglevel=20, portconfig={})
        cdc.device = FakeSerialDevice()
        cdc.set_line_coding(baudrate=921600, parity=0, databits=8, stopbits=2)
        self.assertEqual(cdc.device.stopbits, 2)
        self.assertEqual(cdc.device.bytesize, 8)
        self.assertEqual(cdc.device.baudrate, 921600)


class TestRead(unittest.TestCase):
    def test_read_waits_for_requested_byte(self):
        cdc = SerialClass(loglevel=20, portconfig={})
        cdc.device = EchoingDevice()
        got = cdc.read(1, timeout=200)
        self.assertEqual(got, b"\x5f",
                         "read(1) returned immediately instead of waiting for the echo")


if __name__ == "__main__":
    unittest.main()
