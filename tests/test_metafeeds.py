"""
test_metafeeds.py — Tests for the mitmproxy-based sslstrip replacement.

All subprocess calls are mocked — no real mitmdump process is started.
"""
import sys
import os
from unittest.mock import patch, MagicMock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lib.metafeeds import sslstrip, mitmproxyInteractive


class TestSslstripProxy:
    def test_proxy_launches_mitmdump(self):
        """sslstrip.proxy() must invoke mitmdump, not the old sslstrip.py script."""
        mock_proc = MagicMock()
        mock_proc.pid = 12345

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
            pid = sslstrip().proxy("10000")

        assert pid == 12345
        call_args = mock_popen.call_args[0][0]   # the cmd list
        assert call_args[0] == "mitmdump",        "First arg must be mitmdump, not sslstrip.py"

    def test_proxy_uses_transparent_mode(self):
        """mitmdump must be started with --mode transparent."""
        mock_proc = MagicMock()
        mock_proc.pid = 99

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
            sslstrip().proxy("10000")

        cmd = mock_popen.call_args[0][0]
        assert "--mode" in cmd
        assert "transparent" in cmd

    def test_proxy_sets_listen_port(self):
        """The port argument must be forwarded to --listen-port."""
        mock_proc = MagicMock()
        mock_proc.pid = 99

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
            sslstrip().proxy("9999")

        cmd = mock_popen.call_args[0][0]
        assert "--listen-port" in cmd
        idx = cmd.index("--listen-port")
        assert cmd[idx + 1] == "9999"

    def test_proxy_returns_pid(self):
        """Return value must be the integer PID of the subprocess."""
        mock_proc = MagicMock()
        mock_proc.pid = 55555

        with patch("subprocess.Popen", return_value=mock_proc):
            pid = sslstrip().proxy("10000")

        assert pid == 55555
        assert isinstance(pid, int)

    def test_proxy_raises_if_mitmdump_not_installed(self):
        """FileNotFoundError from Popen must propagate up to the caller."""
        with patch("subprocess.Popen", side_effect=FileNotFoundError("mitmdump not found")):
            with pytest.raises(FileNotFoundError):
                sslstrip().proxy("10000")

    def test_no_sslstrip_py_reference_in_metafeeds(self):
        """Regression guard: sslstrip.py script path must not appear in metafeeds.py."""
        src_path = os.path.join(ROOT, "lib", "metafeeds.py")
        with open(src_path) as f:
            source = f.read()
        assert "sslstrip.py" not in source, (
            "metafeeds.py still references the old sslstrip.py — should use mitmdump"
        )


class TestMitmproxyInteractive:
    def test_start_launches_mitmweb(self):
        """mitmproxyInteractive.start() must invoke mitmweb."""
        mock_proc = MagicMock()
        mock_proc.pid = 77777

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
            pid = mitmproxyInteractive().start("8081")

        assert pid == 77777
        cmd = mock_popen.call_args[0][0]
        assert cmd[0] == "mitmweb"

    def test_start_uses_web_port(self):
        mock_proc = MagicMock()
        mock_proc.pid = 1

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
            mitmproxyInteractive().start("9090")

        cmd = mock_popen.call_args[0][0]
        assert "--web-port" in cmd
        idx = cmd.index("--web-port")
        assert cmd[idx + 1] == "9090"
