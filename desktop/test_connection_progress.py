"""Checks the Tor log format and bounded onion connection wait."""

import ssl
import unittest
from io import StringIO
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from enigma.client.api import EnigmaAPI, OnionConnectError
from enigma.client import qt_gui
from enigma.common import tor
from PyQt5.QtWidgets import QApplication

app = QApplication.instance() or QApplication([])


class ConnectionProgressTests(unittest.TestCase):
    def test_bootstrap_logs_with_stage_names_update_progress(self) -> None:
        values = []

        process = Mock(stdout=StringIO(
            "Dec 02 [notice] Bootstrapped 75% (directory): Loaded directory info\n"
            "Dec 02 [notice] Bootstrapped 100% (done): Done\n"
        ))
        with patch.object(tor.subprocess, "Popen", return_value=process):
            tor._launch({}, "tor", lambda _: None, lambda value, stage: values.append((value, stage)))
        self.assertEqual(values, [(75, "Tor"), (100, "Tor")])

    def test_failed_onion_connect_closes_socket_after_bounded_wait(self) -> None:
        address = SimpleNamespace(host="test.onion", port=80, certificate=b"unused")
        with patch("enigma.client.api.validate_onion_host"), patch("enigma.client.api.ssl.SSLContext"), patch(
            "enigma.client.api.socks.socksocket"
        ) as socket_factory:
            socket_factory.return_value.connect.side_effect = TimeoutError("timed out")
            with self.assertRaises(OnionConnectError):
                EnigmaAPI().connect(address, 12345)
            socket_factory.return_value.settimeout.assert_called_with(60)
            socket_factory.return_value.close.assert_called_once()

    def test_busy_cache_starts_an_owned_temporary_profile(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            shared = Path(directory) / "tor"
            messages = []
            process = Mock(poll=Mock(return_value=None))
            with patch.object(tor, "bundled_binary", return_value="tor"), patch.object(
                tor, "find_free_port", side_effect=[10001, 10002]
            ), patch.object(tor, "_launch", side_effect=[tor.TorProfileBusy(), process]) as launch:
                instance = tor.start_client_tor(shared, "tor", "", "", messages.append, lambda *_: None)
                first, fallback = [call.args[0] for call in launch.call_args_list]
                self.assertEqual(Path(first["DataDirectory"]), shared)
                temporary = Path(fallback["DataDirectory"])
                self.assertNotEqual(temporary, shared)
                self.assertIn("IsolateSOCKSAuth", fallback["SocksPort"])
                self.assertEqual(instance.socks_port, 10002)
                self.assertEqual(messages, ["tor_profile_busy"])
                instance.stop()
                process.terminate.assert_called_once()
                self.assertTrue(shared.exists())
                self.assertFalse(temporary.exists())

    def test_certificate_error_does_not_trigger_a_route_retry(self) -> None:
        process = SimpleNamespace(socks_port=1234, stop=Mock(), alive=Mock(return_value=True))
        with patch.object(qt_gui, "parse_address", return_value=SimpleNamespace()), patch.object(
            qt_gui, "start_client_tor", return_value=process
        ):
            window = qt_gui.ClientWindow()
            window.address_edit.setText("test-address")
            window.api.connect = Mock(side_effect=ssl.SSLCertVerificationError("untrusted certificate"))
            def run(fn, ok, err):
                try:
                    result = fn()
                except Exception as exc:
                    err(exc)
                else:
                    ok(result)
            window.run_api = run
            window.connect_to_server()
            window.api.connect.assert_called_once()
            process.stop.assert_called_once()
            self.assertTrue(window.connect_btn.isEnabled())
            self.assertIn("v2", window.connect_status.text())
            window.close()

    def test_onion_timeout_retries_without_restarting_tor(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            data = Path(directory)
            with patch.object(qt_gui, "CLIENT_DATA", data), patch.object(
                qt_gui, "PREFERENCES", data / "preferences.json"
            ), patch.object(qt_gui, "parse_address", return_value=SimpleNamespace()), patch.object(
                qt_gui, "start_client_tor", return_value=SimpleNamespace(socks_port=1234, stop=Mock(), alive=Mock(return_value=True))
            ) as start_tor, patch.object(qt_gui.time, "sleep"):
                window = qt_gui.ClientWindow()
                window.address_edit.setText("test-address")
                window.api.connect = Mock(side_effect=[OnionConnectError("timed out"), None])
                window.run_api = lambda fn, ok, err: ok(fn())
                window.connect_to_server()
                self.assertEqual(window.api.connect.call_count, 2)
                initial, retry = window.api.connect.call_args_list
                self.assertFalse(initial.kwargs["new_circuit"])
                self.assertTrue(retry.kwargs["new_circuit"])
                start_tor.assert_called_once()
                self.assertEqual(start_tor.call_args.args[1:3], (
                    str(qt_gui.ROOT / "Plug" / "tor.exe"), str(qt_gui.ROOT / "Plug" / "lyrebird.exe"),
                ))
                self.assertIs(window.stack.currentWidget(), window.auth_page)
                window.close()


if __name__ == "__main__":
    unittest.main()
