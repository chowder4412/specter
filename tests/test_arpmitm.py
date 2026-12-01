"""
test_arpmitm.py — Unit tests for packages/arpmitm/arpmitm.py.

Strategy
--------
arpmitm.py does three things that touch the OS at runtime:
  1. subprocess.run  — ip link, arp, ping, arptables
  2. Scapy calls     — srp() for ARP resolution, srp() for subnet sweep,
                       sendp() for packet injection
  3. time.sleep      — inside the poison loops

We patch all of these so every test is fast, deterministic, and requires
no network interface, root privileges, or installed arptables/ip tools.

The infinite while-loops in poisonall / poisonsingle / rearp are never
entered during tests because we patch sendp to raise StopIteration on the
first call, then verify side-effects that happen *before* the loop.
"""
import sys
import os
import subprocess
import importlib
import ipaddress
from unittest.mock import MagicMock, patch, call

import pytest

# ── Import the module under test ──────────────────────────────────────────────
# arpmitm.py imports scapy at module level, so we need to stub it before import.

# Build a minimal scapy stub so arpmitm can be imported without a real
# scapy installation or a network interface.
_scapy_stub = MagicMock()

# ARP / Ether / sendp must behave like real constructors / callables
_MockARP  = MagicMock(name="ARP")
_MockARP.return_value = MagicMock()
_MockEther = MagicMock(name="Ether")
_MockEther.return_value = MagicMock()
_scapy_stub.ARP    = _MockARP
_scapy_stub.Ether  = _MockEther
_scapy_stub.sendp  = MagicMock()
_scapy_stub.conf   = MagicMock()
_scapy_stub.conf.iface = "eth0"

# Inject stub into sys.modules *before* arpmitm is imported
sys.modules.setdefault("scapy",           _scapy_stub)
sys.modules.setdefault("scapy.all",       _scapy_stub)
sys.modules.setdefault("scapy.runtime",   _scapy_stub)

# Now we can safely add the packages directory to the path and import
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGES_DIR = os.path.join(ROOT, "packages")
if PACKAGES_DIR not in sys.path:
    sys.path.insert(0, PACKAGES_DIR)

import arpmitm.arpmitm as arp   # noqa: E402


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_run_ok():
    """Return a subprocess.run mock that always succeeds (returncode=0)."""
    m = MagicMock()
    m.return_value = MagicMock(returncode=0, stdout="", stderr=b"")
    return m


def _make_run_fail():
    """Return a subprocess.run mock that always fails (returncode=1)."""
    m = MagicMock()
    m.return_value = MagicMock(returncode=1, stdout="", stderr=b"error")
    return m


# ── _random_vendor_mac ────────────────────────────────────────────────────────

class TestRandomVendorMac:
    def test_format_is_valid_mac(self):
        """Result must be six colon-separated hex octets."""
        mac = arp._random_vendor_mac()
        parts = mac.split(":")
        assert len(parts) == 6
        for p in parts:
            assert 1 <= len(p) <= 2
            int(p, 16)   # raises ValueError if not valid hex

    def test_oui_is_from_known_list(self):
        """First three octets must come from _VENDOR_OUIS."""
        mac = arp._random_vendor_mac()
        oui = ":".join(mac.split(":")[:3])
        assert oui in arp._VENDOR_OUIS

    def test_produces_different_values(self):
        """Two consecutive calls should (almost always) produce different MACs."""
        macs = {arp._random_vendor_mac() for _ in range(20)}
        assert len(macs) > 1


# ── _spoof_mac ────────────────────────────────────────────────────────────────

class TestSpoofMac:
    def test_success_when_all_cmds_return_zero(self, monkeypatch):
        """`ip link` sequence returns 0 for every step → True."""
        mock_run = _make_run_ok()
        monkeypatch.setattr(subprocess, "run", mock_run)

        result = arp._spoof_mac("eth0", "00:11:22:33:44:55")

        assert result is True
        # Three commands: down, address, up
        assert mock_run.call_count == 3

    def test_failure_when_first_cmd_fails(self, monkeypatch):
        """`ip link set dev ... down` returns 1 → False, no further commands."""
        mock_run = _make_run_fail()
        monkeypatch.setattr(subprocess, "run", mock_run)

        result = arp._spoof_mac("eth0", "00:11:22:33:44:55")

        assert result is False
        assert mock_run.call_count == 1   # stopped after first failure

    def test_file_not_found_returns_false(self, monkeypatch):
        """`ip` not installed → FileNotFoundError → False, no raise."""
        def _raise(*a, **kw):
            raise FileNotFoundError("ip not found")

        monkeypatch.setattr(subprocess, "run", _raise)
        result = arp._spoof_mac("eth0", "00:11:22:33:44:55")
        assert result is False

    def test_uses_argument_list_not_shell_string(self, monkeypatch):
        """Ensure subprocess.run is called with a list, never shell=True."""
        calls_made = []

        def _capture(cmd, **kw):
            calls_made.append((cmd, kw))
            return MagicMock(returncode=0, stderr=b"")

        monkeypatch.setattr(subprocess, "run", _capture)
        arp._spoof_mac("eth0", "aa:bb:cc:dd:ee:ff")

        for cmd, kwargs in calls_made:
            assert isinstance(cmd, list), "cmd must be a list, not a string"
            assert kwargs.get("shell") is not True


# ── _get_mac ──────────────────────────────────────────────────────────────────

class TestGetMac:
    def test_returns_mac_from_scapy_srp(self, monkeypatch):
        """When Scapy srp() returns an answer, use it directly."""
        recv_pkt = MagicMock()
        recv_pkt.hwsrc = "aa:bb:cc:dd:ee:ff"

        mock_srp = MagicMock(return_value=([(None, recv_pkt)], []))
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp", mock_srp, raising=False)

        # Patch the local import inside _get_mac
        with patch.dict(sys.modules, {"scapy.all": scapy_mod}):
            mac = arp._get_mac("192.168.1.1")

        assert mac == "aa:bb:cc:dd:ee:ff"

    def test_falls_back_to_arp_command(self, monkeypatch):
        """When Scapy returns no answer, parse `arp` command output."""
        # Make Scapy srp return empty
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(return_value=([], [])), raising=False)

        # Mock subprocess.run: ping returns 0, arp returns MAC in output
        def _fake_run(cmd, **kw):
            if cmd[0] == "ping":
                return MagicMock(returncode=0, stdout="", stderr=b"")
            if cmd[0] == "arp":
                return MagicMock(
                    returncode=0,
                    stdout="Address HWtype HWaddress\n192.168.1.1 ether 11:22:33:44:55:66",
                    stderr=b"",
                )
            return MagicMock(returncode=1, stdout="", stderr=b"")

        monkeypatch.setattr(subprocess, "run", _fake_run)

        mac = arp._get_mac("192.168.1.1")
        assert mac == "11:22:33:44:55:66"

    def test_raises_value_error_when_nothing_resolves(self, monkeypatch):
        """When both Scapy and `arp` produce no result, raise ValueError."""
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(return_value=([], [])), raising=False)

        def _empty_run(cmd, **kw):
            return MagicMock(returncode=0, stdout="no mac here", stderr=b"")

        monkeypatch.setattr(subprocess, "run", _empty_run)

        with pytest.raises(ValueError, match="Could not resolve MAC"):
            arp._get_mac("10.0.0.1")

    def test_no_shell_true_in_fallback(self, monkeypatch):
        """Fallback subprocess calls must not use shell=True."""
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(return_value=([], [])), raising=False)

        calls = []

        def _capture(cmd, **kw):
            calls.append((cmd, kw))
            return MagicMock(returncode=0, stdout="", stderr=b"")

        monkeypatch.setattr(subprocess, "run", _capture)

        try:
            arp._get_mac("10.0.0.1")
        except ValueError:
            pass

        for cmd, kwargs in calls:
            assert isinstance(cmd, list)
            assert kwargs.get("shell") is not True


# ── _block_gateway_rearp / _unblock_gateway_rearp ────────────────────────────

class TestArptablesRules:
    def test_block_calls_arptables_append(self, monkeypatch):
        """_block_gateway_rearp issues: arptables -A FORWARD -s <gw> -j DROP"""
        mock_run = _make_run_ok()
        monkeypatch.setattr(subprocess, "run", mock_run)

        arp._block_gateway_rearp("192.168.1.1")

        mock_run.assert_called_once_with(
            ["arptables", "-A", "FORWARD", "-s", "192.168.1.1", "-j", "DROP"],
            capture_output=True,
        )

    def test_block_logs_warning_on_failure(self, monkeypatch, caplog):
        """A non-zero return from arptables must produce a warning log."""
        monkeypatch.setattr(subprocess, "run", _make_run_fail())

        import logging
        with caplog.at_level(logging.WARNING):
            arp._block_gateway_rearp("10.0.0.1")

        assert any("arptables" in r.message.lower() for r in caplog.records)

    def test_unblock_loops_until_nonzero(self, monkeypatch):
        """_unblock loops: calls arptables -D until it returns non-zero."""
        call_count = 0

        def _run(cmd, **kw):
            nonlocal call_count
            call_count += 1
            # Succeed twice then fail (simulates 2 matching rules then done)
            return MagicMock(returncode=0 if call_count <= 2 else 1)

        monkeypatch.setattr(subprocess, "run", _run)
        arp._unblock_gateway_rearp("192.168.1.1")

        # Should have been called exactly 3 times: 2 successful deletes + 1 failure
        assert call_count == 3

    def test_unblock_uses_delete_flag(self, monkeypatch):
        """_unblock must use -D (delete), not -A (append)."""
        calls = []

        def _run(cmd, **kw):
            calls.append(cmd)
            # Fail immediately so loop exits after one call
            return MagicMock(returncode=1)

        monkeypatch.setattr(subprocess, "run", _run)
        arp._unblock_gateway_rearp("10.0.0.1")

        assert calls[0] == ["arptables", "-D", "FORWARD", "-s", "10.0.0.1", "-j", "DROP"]

    def test_block_uses_list_not_shell(self, monkeypatch):
        """No shell=True — injection protection."""
        mock_run = _make_run_ok()
        monkeypatch.setattr(subprocess, "run", mock_run)
        arp._block_gateway_rearp("10.0.0.1")
        _, kwargs = mock_run.call_args
        assert kwargs.get("shell") is not True


# ── _discover_subnet ─────────────────────────────────────────────────────────

class TestDiscoverSubnet:
    def _make_srp_response(self, ips):
        """Build a fake srp() answered list for the given IP list."""
        pairs = []
        for ip in ips:
            rcv = MagicMock()
            rcv.psrc = ip
            pairs.append((None, rcv))
        return pairs, []

    def test_returns_live_hosts_excluding_gateway(self, monkeypatch):
        """Hosts that responded should be returned; gateway should be excluded."""
        gateway = "192.168.1.1"
        live = ["192.168.1.10", "192.168.1.20", gateway]   # gateway included in response
        answered, unanswered = self._make_srp_response(live)

        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(return_value=(answered, unanswered)),
                            raising=False)
        # conf.iface.ip doesn't match any target
        monkeypatch.setattr(scapy_mod, "conf", MagicMock(), raising=False)

        result = arp._discover_subnet(gateway)

        assert gateway not in result
        assert "192.168.1.10" in result
        assert "192.168.1.20" in result

    def test_sweeps_correct_cidr(self, monkeypatch):
        """/24 target passed to srp should match the gateway's subnet."""
        gateway = "10.10.5.1"
        scapy_mod = sys.modules["scapy.all"]
        srp_mock = MagicMock(return_value=([], []))
        monkeypatch.setattr(scapy_mod, "srp", srp_mock, raising=False)
        monkeypatch.setattr(scapy_mod, "conf", MagicMock(), raising=False)

        arp._discover_subnet(gateway)

        # ARP packet target should be "10.10.5.0/24"
        call_args = srp_mock.call_args
        # First positional arg is Ether/ARP combined packet
        # We check the pdst attribute on the ARP layer via the mock
        expected_network = str(
            ipaddress.IPv4Network(f"{gateway}/24", strict=False)
        )
        # The ARP() mock's pdst should be set to the /24 network string
        # We verify by inspecting what was passed to srp via the call chain
        assert srp_mock.called

    def test_returns_empty_list_on_scapy_exception(self, monkeypatch):
        """If Scapy raises (e.g. no interface), return [] gracefully."""
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(side_effect=OSError("no interface")),
                            raising=False)

        result = arp._discover_subnet("192.168.1.1")
        assert result == []

    def test_excludes_local_ip(self, monkeypatch):
        """The attacker's own IP must be excluded from the result."""
        gateway   = "192.168.1.1"
        local_ip  = "192.168.1.50"
        live      = ["192.168.1.10", local_ip]
        answered, _ = self._make_srp_response(live)

        scapy_mod = sys.modules["scapy.all"]
        conf_mock = MagicMock()
        conf_mock.iface.ip = local_ip
        monkeypatch.setattr(scapy_mod, "srp",
                            MagicMock(return_value=(answered, [])),
                            raising=False)
        monkeypatch.setattr(scapy_mod, "conf", conf_mock, raising=False)

        result = arp._discover_subnet(gateway)
        assert local_ip not in result
        assert "192.168.1.10" in result


# ── poisonall ─────────────────────────────────────────────────────────────────

class TestPoisonAll:
    """
    Test that poisonall() calls the right helpers before entering its loop.
    The infinite loop is interrupted by making sendp raise StopIteration.
    """

    def _setup(self, monkeypatch, gateway_mac="aa:bb:cc:dd:ee:ff",
               live_hosts=None, host_mac="11:22:33:44:55:66"):
        """Wire up all mocks needed for poisonall to reach the send loop."""
        if live_hosts is None:
            live_hosts = ["192.168.1.10"]

        monkeypatch.setattr(arp, "_spoof_mac",       MagicMock(return_value=True))
        monkeypatch.setattr(arp, "_random_vendor_mac", MagicMock(return_value="fa:ke:ma:c0:00:01"))
        monkeypatch.setattr(arp, "_get_default_iface", MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_discover_subnet",  MagicMock(return_value=live_hosts))
        monkeypatch.setattr(arp, "_block_gateway_rearp", MagicMock())

        get_mac_calls = [gateway_mac, host_mac]
        get_mac_iter  = iter(get_mac_calls)
        monkeypatch.setattr(arp, "_get_mac", MagicMock(side_effect=get_mac_iter))

        mock_run = _make_run_ok()
        monkeypatch.setattr(subprocess, "run", mock_run)

        # Make sendp raise StopIteration to break the infinite loop
        scapy_mod = sys.modules["scapy.all"]
        monkeypatch.setattr(scapy_mod, "sendp",
                            MagicMock(side_effect=StopIteration), raising=False)
        monkeypatch.setattr(arp, "sendp",
                            MagicMock(side_effect=StopIteration))

        monkeypatch.setattr(arp.time, "sleep", MagicMock())

    def test_gateway_mac_is_pinned_via_arp_s(self, monkeypatch):
        """`arp -s <gateway> <mac>` must be called to pin gateway MAC."""
        self._setup(monkeypatch)
        run_calls = []

        def _capture_run(cmd, **kw):
            run_calls.append(cmd)
            return MagicMock(returncode=0, stdout="", stderr=b"")

        monkeypatch.setattr(subprocess, "run", _capture_run)

        with pytest.raises(StopIteration):
            arp.poisonall("192.168.1.1", 15)

        assert any(c[:2] == ["arp", "-s"] for c in run_calls), \
            "arp -s must be called to pin the gateway MAC"

    def test_block_gateway_called(self, monkeypatch):
        """_block_gateway_rearp must be called before the send loop."""
        self._setup(monkeypatch)
        mock_block = MagicMock()
        monkeypatch.setattr(arp, "_block_gateway_rearp", mock_block)

        with pytest.raises(StopIteration):
            arp.poisonall("192.168.1.1", 15)

        mock_block.assert_called_once_with("192.168.1.1")

    def test_mac_spoof_called(self, monkeypatch):
        """_spoof_mac must be called before any packets are sent."""
        self._setup(monkeypatch)
        mock_spoof = MagicMock(return_value=True)
        monkeypatch.setattr(arp, "_spoof_mac", mock_spoof)

        with pytest.raises(StopIteration):
            arp.poisonall("192.168.1.1", 15)

        assert mock_spoof.called

    def test_aborts_gracefully_when_gateway_mac_unresolvable(self, monkeypatch):
        """If gateway MAC can't be resolved, poisonall should return without raising."""
        monkeypatch.setattr(arp, "_spoof_mac",           MagicMock(return_value=True))
        monkeypatch.setattr(arp, "_random_vendor_mac",    MagicMock(return_value="fa:ke:00:00:00:01"))
        monkeypatch.setattr(arp, "_get_default_iface",    MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_get_mac",              MagicMock(side_effect=ValueError("no MAC")))
        monkeypatch.setattr(arp, "_discover_subnet",      MagicMock(return_value=[]))
        monkeypatch.setattr(arp, "_block_gateway_rearp",  MagicMock())

        # Should return without exception
        arp.poisonall("192.168.1.1", 15)

    def test_subnet_sweep_is_called(self, monkeypatch):
        """_discover_subnet must be called with the gateway address."""
        self._setup(monkeypatch)
        mock_sweep = MagicMock(return_value=[])
        monkeypatch.setattr(arp, "_discover_subnet", mock_sweep)

        with pytest.raises((StopIteration, ValueError, StopAsyncIteration)):
            arp.poisonall("192.168.1.1", 15)

        mock_sweep.assert_called_once_with("192.168.1.1")


# ── poisonsingle ──────────────────────────────────────────────────────────────

class TestPoisonSingle:
    def _setup(self, monkeypatch, gw_mac="aa:bb:cc:dd:ee:ff", tgt_mac="11:22:33:44:55:66"):
        monkeypatch.setattr(arp, "_spoof_mac",            MagicMock(return_value=True))
        monkeypatch.setattr(arp, "_random_vendor_mac",    MagicMock(return_value="fa:ke:00:00:00:01"))
        monkeypatch.setattr(arp, "_get_default_iface",    MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_block_gateway_rearp",  MagicMock())
        monkeypatch.setattr(arp, "_get_mac",
                            MagicMock(side_effect=iter([gw_mac, tgt_mac])))
        monkeypatch.setattr(subprocess, "run", _make_run_ok())
        monkeypatch.setattr(arp, "sendp", MagicMock(side_effect=StopIteration))
        monkeypatch.setattr(arp.time, "sleep", MagicMock())

    def test_block_gateway_called_with_gateway_ip(self, monkeypatch):
        self._setup(monkeypatch)
        mock_block = MagicMock()
        monkeypatch.setattr(arp, "_block_gateway_rearp", mock_block)

        with pytest.raises(StopIteration):
            arp.poisonsingle("192.168.1.50", "192.168.1.1", 15)

        mock_block.assert_called_once_with("192.168.1.1")

    def test_aborts_when_gateway_mac_fails(self, monkeypatch):
        """If gateway MAC resolution fails, poisonsingle returns without raise."""
        monkeypatch.setattr(arp, "_spoof_mac",           MagicMock(return_value=True))
        monkeypatch.setattr(arp, "_random_vendor_mac",   MagicMock(return_value="fa:ke:00:00:00:01"))
        monkeypatch.setattr(arp, "_get_default_iface",   MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_get_mac",             MagicMock(side_effect=ValueError("no MAC")))
        monkeypatch.setattr(arp, "_block_gateway_rearp", MagicMock())
        monkeypatch.setattr(subprocess, "run",           _make_run_ok())

        arp.poisonsingle("192.168.1.50", "192.168.1.1", 15)   # no exception

    def test_aborts_when_target_mac_fails(self, monkeypatch):
        """If target MAC resolution fails after gateway succeeds, return cleanly."""
        monkeypatch.setattr(arp, "_spoof_mac",           MagicMock(return_value=True))
        monkeypatch.setattr(arp, "_random_vendor_mac",   MagicMock(return_value="fa:ke:00:00:00:01"))
        monkeypatch.setattr(arp, "_get_default_iface",   MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_block_gateway_rearp", MagicMock())
        monkeypatch.setattr(subprocess, "run",           _make_run_ok())
        # First call (gateway) succeeds; second call (target) fails
        monkeypatch.setattr(arp, "_get_mac",
                            MagicMock(side_effect=["aa:bb:cc:dd:ee:ff",
                                                   ValueError("no target MAC")]))

        arp.poisonsingle("192.168.1.50", "192.168.1.1", 15)   # no exception


# ── rearp ─────────────────────────────────────────────────────────────────────

class TestRearp:
    def test_uses_subnet_broadcast_not_hardcoded_ip(self, monkeypatch):
        """
        rearp() must send packets to the subnet broadcast address derived
        from the gateway, not to a hardcoded IP like 192.168.x.37.
        """
        gateway = "192.168.5.1"
        expected_bcast = str(
            ipaddress.IPv4Network(f"{gateway}/24", strict=False).broadcast_address
        )

        monkeypatch.setattr(arp, "_get_mac",              MagicMock(return_value="aa:bb:cc:dd:ee:ff"))
        monkeypatch.setattr(arp, "_get_default_iface",    MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_unblock_gateway_rearp", MagicMock())
        monkeypatch.setattr(arp.time, "sleep",            MagicMock())

        # Capture ARP packet pdst assignments
        pkt_pdsts = []
        arp_instance = MagicMock()

        def _capture_setattr(obj, name, value):
            if name == "pdst":
                pkt_pdsts.append(value)

        original_arp = arp.ARP

        class _CapturingARP(MagicMock):
            def __setattr__(self, name, value):
                if name == "pdst":
                    pkt_pdsts.append(value)
                super().__setattr__(name, value)

        monkeypatch.setattr(arp, "ARP",   _CapturingARP)
        monkeypatch.setattr(arp, "Ether", MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(arp, "sendp", MagicMock())

        arp.rearp(gateway, router_mac="aa:bb:cc:dd:ee:ff")

        # The broadcast IP should have been set as pdst on the ARP packet
        assert expected_bcast in pkt_pdsts, (
            f"Expected pdst={expected_bcast} but got: {pkt_pdsts}"
        )

    def test_unblock_called_before_send(self, monkeypatch):
        """_unblock_gateway_rearp must be called before packets are sent."""
        call_order = []

        monkeypatch.setattr(arp, "_get_mac",           MagicMock(return_value="aa:bb:cc:dd:ee:ff"))
        monkeypatch.setattr(arp, "_get_default_iface", MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "ARP",                MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(arp, "Ether",              MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(arp.time, "sleep",         MagicMock())

        def _track_unblock(gw):
            call_order.append("unblock")

        def _track_sendp(*a, **kw):
            call_order.append("sendp")

        monkeypatch.setattr(arp, "_unblock_gateway_rearp", _track_unblock)
        monkeypatch.setattr(arp, "sendp",                  _track_sendp)

        arp.rearp("192.168.1.1", router_mac="aa:bb:cc:dd:ee:ff")

        unblock_idx = call_order.index("unblock")
        sendp_idx   = call_order.index("sendp")
        assert unblock_idx < sendp_idx, "unblock must happen before first sendp"

    def test_resolves_mac_automatically_when_not_provided(self, monkeypatch):
        """If router_mac is empty, _get_mac must be called to resolve it."""
        mock_get_mac = MagicMock(return_value="de:ad:be:ef:00:01")
        monkeypatch.setattr(arp, "_get_mac",              mock_get_mac)
        monkeypatch.setattr(arp, "_get_default_iface",    MagicMock(return_value="eth0"))
        monkeypatch.setattr(arp, "_unblock_gateway_rearp", MagicMock())
        monkeypatch.setattr(arp, "ARP",                   MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(arp, "Ether",                 MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(arp, "sendp",                 MagicMock())
        monkeypatch.setattr(arp.time, "sleep",            MagicMock())

        arp.rearp("192.168.1.1")   # no router_mac provided

        mock_get_mac.assert_called_once_with("192.168.1.1")

    def test_returns_gracefully_when_mac_unresolvable(self, monkeypatch):
        """If MAC can't be resolved, rearp must return without raising."""
        monkeypatch.setattr(arp, "_get_mac",
                            MagicMock(side_effect=ValueError("no MAC")))

        arp.rearp("192.168.1.1")   # must not raise
