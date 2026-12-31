import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import mtk
from mtkclient.Library.Connection.usblib import UsbClass
from mtkclient.Library.DA.mtk_da_handler import DaHandler
from mtkclient.Library.Port import Port
from mtkclient.Library.settings import HwParam, state_file
from mtkclient.config.mtk_config import MtkConfig
from mtkclient.config.usb_ids import default_ids


class UsbPathTest(unittest.TestCase):
    def test_cli_selector_before_and_after_command(self):
        with patch("mtkclient.Library.mtk_main.DaHandler") as handler, \
                patch("usb.backend.libusb1.get_backend", return_value=None):
            handler.return_value.connect.return_value = None
            for args in (["--usb-path", "1-2.3", "printgpt"],
                         ["w", "boot", "example.img", "--usb-path", "1-2.3"]):
                with patch("sys.argv", ["mtk.py"] + args), self.assertRaises(SystemExit) as exit_code:
                    mtk.main()
                self.assertEqual(exit_code.exception.code, 0)
                device = handler.return_value.connect.call_args.args[0]
                self.assertEqual(device.port.cdc.usb_path, "1-2.3")
                self.assertEqual(device.config.usb_path, "1-2.3")
                handler.reset_mock()

    def test_standalone_parser_keeps_serialport_default(self):
        self.assertIsNone(mtk.create_base_parser().parse_args([]).serialport)

    def test_bad_or_conflicting_selector(self):
        for args in (["printgpt", "--usb-path", "1-2.*"],
                     ["--serialport", "COM3", "printgpt", "--usb-path", "1-2.3"]):
            with patch("sys.argv", ["mtk.py"] + args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    mtk.main()
                self.assertEqual(error.exception.code, 2)

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    @patch("mtkclient.Library.mtk_main.DaHandler")
    def test_nested_selector_rejected_before_connect(self, handler, _backend):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "commands.txt"
            script.write_text("printgpt\nprintgpt --usb-path=1-2.3\n")
            for args in (["multi", "printgpt;printgpt --usb-path 1-2.3"],
                         ["--usb-path", "1-2.2", "script", str(script)],
                         ["--usb-path", "1-2.2", "multi", "printgpt --serialport COM3"]):
                with patch("sys.argv", ["mtk.py"] + args), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        mtk.main()
                    self.assertEqual(error.exception.code, 2)
                    handler.return_value.connect.assert_not_called()

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    @patch("mtkclient.Library.mtk_main.DaHandler")
    def test_batch_uses_one_outer_selector(self, handler, _backend):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "commands.txt"
            script.write_text("printgpt\nreset\n")
            for args in (["multi", "printgpt;reset"], ["script", str(script)]):
                with patch("sys.argv", ["mtk.py", "--usb-path", "1-2.2"] + args):
                    mtk.main()
                da = handler.return_value
                da.connect.assert_called_once()
                self.assertEqual(da.connect.call_args.args[0].port.cdc.usb_path, "1-2.2")
                self.assertEqual([c.args[1] for c in da.handle_da_cmds.call_args_list], ["printgpt", "reset"])
                handler.reset_mock()

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    @patch("mtkclient.Library.mtk_main.DaHandler")
    def test_batch_does_not_normalize_whitespace(self, handler, _backend):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "commands.txt"
            script.write_text("printgpt\n  w boot boot.img\n")
            for args in (["multi", "printgpt; e userdata"], ["multi", "w boot  boot.img"],
                         ["multi", "w boot boot.img "], ["script", str(script)]):
                with patch("sys.argv", ["mtk.py"] + args), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        mtk.main()
                    self.assertEqual(error.exception.code, 2)
                    handler.return_value.connect.assert_not_called()
                    handler.return_value.handle_da_cmds.assert_not_called()

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    @patch("mtkclient.Library.mtk_main.DaHandler")
    def test_legacy_batch_serial_options(self, handler, _backend):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "commands.txt"
            script.write_text("printgpt --serialport COM3\nreset\n")
            for args, port in ((["multi", "printgpt --serialport;reset"], None),
                               (["script", str(script)], None),
                               (["--serialport", "COM3", "script", str(script)], "COM3")):
                with patch("sys.argv", ["mtk.py"] + args):
                    mtk.main()
                da = handler.return_value
                da.connect.assert_called_once()
                self.assertEqual(da.connect.call_args.args[0].serialportname, port)
                self.assertEqual([c.args[1] for c in da.handle_da_cmds.call_args_list], ["printgpt", "reset"])
                handler.reset_mock()

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    def test_external_config_without_usb_path(self, _backend):
        config = SimpleNamespace(gui=None)
        self.assertEqual(HwParam(config, None, path="").paramfile, "hwparam.json")
        self.assertEqual(state_file(config), ".state")
        port = Port(SimpleNamespace(config=config), default_ids)
        self.assertIsNone(port.cdc.usb_path)

    def test_wl_excludes_session_files_from_all_ports(self):
        loader = Mock()
        loader.detect_partition.return_value = (False, None)
        handler = DaHandler(SimpleNamespace(config=MtkConfig(), daloader=loader))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nested").mkdir()
            for name in (".state", "hwparam.json", ".state-1-1", "hwparam-1-2.2.json",
                         "nested/.state-1-2.3", "nested/hwparam-1-2.3.json", "nested/boot.img"):
                (root / name).touch()
            with patch.object(handler, "error"), contextlib.redirect_stdout(io.StringIO()):
                handler.da_wl("user", directory)
                loader.detect_partition.assert_called_once_with("boot", "user")
                handler.da_wl("boot1", directory)
                loader.writeflash.assert_called_once()
                self.assertEqual(loader.writeflash.call_args.kwargs["filename"], str(root / "nested/boot.img"))

    @patch("usb.backend.libusb1.get_backend", return_value=None)
    def test_reconnect_and_missing_port(self, _backend):
        usb = UsbClass(portconfig=default_ids, usb_path="1-2.3")

        def phone(bus, ports, address, pid=0x2000, device_class=2):
            return SimpleNamespace(bus=bus, port_numbers=ports, address=address, idVendor=0x0E8D,
                                   idProduct=pid, bDeviceClass=device_class,
                                   get_active_configuration=lambda: SimpleNamespace(bNumInterfaces=1))

        devices = [phone(1, (2, 2), 10), phone(2, (2, 3), 11), phone(1, None, 12)]

        def find(find_all=False, custom_match=None, backend=None, **kwargs):
            matches = [d for d in devices if all(getattr(d, k) == v for k, v in kwargs.items())
                       and (custom_match is None or custom_match(d))]
            return matches if find_all else next(iter(matches), None)

        with patch("usb.core.find", side_effect=find), patch("usb.util.find_descriptor"), \
                patch("usb.util.claim_interface"), patch("usb.util.dispose_resources"):
            self.assertFalse(usb.connect())
            for target in (phone(1, (2, 3), 45), phone(1, (2, 3), 92, 0x2001, 0)):
                devices.append(target)
                self.assertTrue(usb.connect())
                self.assertIs(usb.device, target)
                self.assertIs(usb._find(backend=object()), target)
                devices.remove(target)
                self.assertFalse(usb.connect())
                self.assertIsNone(usb.device)
            usb.usb_path = None
            self.assertTrue(usb.connect())
            self.assertIs(usb.device, devices[0])

    def test_session_files(self):
        config = MtkConfig()
        for path, suffix in ((None, ""), ("1-2.2", "-1-2.2"), ("1-2.3", "-1-2.3")):
            config.usb_path = path
            hw = HwParam(config, None, path="")
            self.assertEqual(state_file(config), ".state" + suffix)
            self.assertEqual(hw.paramfile, "hwparam" + suffix + ".json")


if __name__ == "__main__":
    unittest.main()
