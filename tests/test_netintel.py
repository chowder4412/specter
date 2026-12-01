"""
test_netintel.py — Unit tests for lib/netintel.py.

Strategy
--------
The scan() function calls scapy.sniff() which requires a real NIC and root.
We mock sniff() to return synthetic packet lists built from minimal MagicMock
objects, and patch the scapy layer constants (Ether, IP, UDP, TCP, ARP) so the
`in pkt` membership tests evaluate correctly.

We also test the pure logic paths: _analyse(), NetworkIndicators.to_dict(),
and the cache TTL.
"""
import time
import threading
import sys
import importlib
from unittest.mock import MagicMock, patch

import pytest

# ── Scapy stub ────────────────────────────────────────────────────────────────
# netintel.py does a conditional `try: from scapy.all import …` at module level.
# We make that import succeed but point it at mocks, then force a fresh import
# of netintel so it picks up the stubs.

_scapy_stub = MagicMock()

# Packet layer classes — we use sentinel objects so `Layer in pkt` logic works
class _EtherCls:  pass
class _IPCls:     pass
class _UDPCls:    pass
class _TCPCls:    pass
class _ARPCls:    pass

_scapy_stub.Ether = _EtherCls
_scapy_stub.IP    = _IPCls
_scapy_stub.UDP   = _UDPCls
_scapy_stub.TCP   = _TCPCls
_scapy_stub.ARP   = _ARPCls
_scapy_stub.sniff = MagicMock(return_value=[])
_scapy_stub.conf  = MagicMock()
_scapy_stub.conf.iface = "eth0"

sys.modules.setdefault("scapy",         _scapy_stub)
sys.modules.setdefault("scapy.all",     _scapy_stub)
sys.modules.setdefault("scapy.runtime", _scapy_stub)

# Force a fresh import of netintel so it uses our stubs
if "lib.netintel" in sys.modules:
    del sys.modules["lib.netintel"]

import lib.netintel as ni

# After import, patch the layer references inside the module to our sentinels
ni.Ether   = _EtherCls
ni.IP      = _IPCls
ni.UDP     = _UDPCls
ni.TCP     = _TCPCls
ni.ScapyARP = _ARPCls
ni._SCAPY_OK = True


# ── Packet factory helpers ────────────────────────────────────────────────────

def _make_pkt(*layers):
    """
    Build a mock packet that contains the given layer classes.

    `Layer in pkt` is implemented by __contains__ — our mock checks
    whether the layer class is in a set attached to the packet.
    """
    pkt = MagicMock()
    layer_set = set(layers)

    pkt.__contains__ = lambda self, item: item in layer_set

    # Pre-configure layer accessors
    pkt.__getitem__ = lambda self, layer: _make_layer_data(layer)
    return pkt


def _make_layer_data(layer):
    """Return a preconfigured MagicMock for the given layer class."""
    m = MagicMock()
    if layer is _EtherCls:
        m.type = 0x0800         # default non-EAPOL
        m.dst  = "00:00:00:00:00:00"
    elif layer is _UDPCls:
        m.dport = 80            # default non-QUIC
    elif layer is _TCPCls:
        m.dport = 80
    elif layer is _IPCls:
        m.dst = "8.8.8.8"
    elif layer is _ARPCls:
        m.op = 1                # request by default
    return m


def _eapol_pkt():
    """Simulate an 802.1X EAPOL frame."""
    pkt = _make_pkt(_EtherCls)
    ether_layer = MagicMock()
    ether_layer.type = 0x888e
    ether_layer.dst  = "01:80:c2:00:00:00"
    pkt.__getitem__ = lambda self, l: ether_layer
    return pkt


def _stp_pkt():
    """Simulate an STP BPDU (managed switch indicator)."""
    pkt = _make_pkt(_EtherCls)
    ether_layer = MagicMock()
    ether_layer.type = 0x0800
    ether_layer.dst  = "01:80:c2:00:00:00"
    pkt.__getitem__ = lambda self, l: ether_layer
    return pkt


def _quic_pkt():
    """Simulate UDP/443 QUIC traffic."""
    pkt = _make_pkt(_UDPCls)
    udp_layer = MagicMock()
    udp_layer.dport = 443
    pkt.__getitem__ = lambda self, l: udp_layer
    return pkt


def _arp_request_pkt():
    pkt = _make_pkt(_ARPCls)
    arp_layer = MagicMock()
    arp_layer.op = 1   # who-has
    pkt.__getitem__ = lambda self, l: arp_layer
    return pkt


def _arp_reply_pkt():
    pkt = _make_pkt(_ARPCls)
    arp_layer = MagicMock()
    arp_layer.op = 2   # is-at
    pkt.__getitem__ = lambda self, l: arp_layer
    return pkt


def _edr_pkt(dst_ip="35.82.10.1", dst_port=443):
    """Simulate TCP traffic to a known EDR endpoint."""
    pkt = _make_pkt(_IPCls, _TCPCls)

    def _getitem(self, layer):
        if layer is _IPCls:
            m = MagicMock(); m.dst = dst_ip; return m
        if layer is _TCPCls:
            m = MagicMock(); m.dport = dst_port; return m
        return MagicMock()

    pkt.__getitem__ = _getitem
    return pkt


# ── NetworkIndicators ─────────────────────────────────────────────────────────

class TestNetworkIndicators:
    def test_to_dict_keys_present(self):
        """to_dict() must return all expected top-level keys."""
        ind = ni.NetworkIndicators()
        d   = ind.to_dict()
        assert {"dot1x", "quic", "arp_monitor", "managed_switch", "edr", "meta"} == set(d.keys())

    def test_default_all_low_risk(self):
        """Default (no detections) indicator dict must have risk=low everywhere."""
        ind = ni.NetworkIndicators()
        d   = ind.to_dict()
        for key in ("dot1x", "quic", "arp_monitor", "managed_switch", "edr"):
            assert d[key]["risk"] == "low", f"{key} should be low risk by default"

    def test_dot1x_detected_raises_risk_to_high(self):
        ind = ni.NetworkIndicators(dot1x_detected=True)
        assert ind.to_dict()["dot1x"]["risk"] == "high"

    def test_quic_detected_raises_risk_to_medium(self):
        ind = ni.NetworkIndicators(quic_detected=True)
        assert ind.to_dict()["quic"]["risk"] == "medium"

    def test_arp_monitor_detected_raises_risk_to_high(self):
        ind = ni.NetworkIndicators(arp_monitor_suspected=True)
        assert ind.to_dict()["arp_monitor"]["risk"] == "high"

    def test_managed_switch_raises_risk_to_medium(self):
        ind = ni.NetworkIndicators(managed_switch=True)
        assert ind.to_dict()["managed_switch"]["risk"] == "medium"

    def test_edr_detected_raises_risk_to_high(self):
        ind = ni.NetworkIndicators(edr_suspected=True, edr_hints=["crowdstrike"])
        assert ind.to_dict()["edr"]["risk"] == "high"

    def test_meta_block_present(self):
        """Meta block must include interface, sniff_duration, sniff_time, error."""
        ind = ni.NetworkIndicators(interface="eth0", sniff_duration=12, sniff_time=11.2)
        d   = ind.to_dict()["meta"]
        assert d["interface"]      == "eth0"
        assert d["sniff_duration"] == 12
        assert d["sniff_time"]     == 11.2
        assert d["error"]          == ""


# ── _analyse ──────────────────────────────────────────────────────────────────

class TestAnalyse:
    def test_empty_packet_list_returns_clean_indicators(self):
        ind = ni._analyse([])
        assert ind.dot1x_detected      is False
        assert ind.quic_detected       is False
        assert ind.managed_switch      is False
        assert ind.edr_suspected       is False
        assert ind.arp_monitor_suspected is False

    def test_detects_dot1x_from_eapol_frame(self):
        ind = ni._analyse([_eapol_pkt()])
        assert ind.dot1x_detected      is True
        assert ind.dot1x_frame_count   == 1

    def test_counts_multiple_eapol_frames(self):
        ind = ni._analyse([_eapol_pkt(), _eapol_pkt(), _eapol_pkt()])
        assert ind.dot1x_frame_count == 3

    def test_detects_managed_switch_from_stp_bpdu(self):
        ind = ni._analyse([_stp_pkt()])
        assert ind.managed_switch is True

    def test_detects_quic_from_udp_443(self):
        ind = ni._analyse([_quic_pkt()])
        assert ind.quic_detected is True
        assert ind.quic_flows    == 1

    def test_quic_flow_count_increments(self):
        ind = ni._analyse([_quic_pkt(), _quic_pkt()])
        assert ind.quic_flows == 2

    def test_detects_edr_from_known_ip_prefix(self):
        """Traffic to a known CrowdStrike IP prefix must flag EDR."""
        ind = ni._analyse([_edr_pkt(dst_ip="35.82.100.5", dst_port=443)])
        assert ind.edr_suspected is True
        assert any("35.82." in h for h in ind.edr_hints)

    def test_detects_edr_on_port_8443(self):
        ind = ni._analyse([_edr_pkt(dst_ip="35.82.1.1", dst_port=8443)])
        assert ind.edr_suspected is True

    def test_no_edr_on_benign_traffic(self):
        """Port 443 to a non-EDR IP must not trigger EDR detection."""
        ind = ni._analyse([_edr_pkt(dst_ip="93.184.216.34", dst_port=443)])
        assert ind.edr_suspected is False

    def test_arp_monitor_detected_when_reply_ratio_high(self):
        """
        High reply/request ratio (>3.0 with >5 replies) should trigger
        arp_monitor_suspected.
        """
        packets = (
            [_arp_request_pkt()] +          # 1 request
            [_arp_reply_pkt()] * 10         # 10 replies  → ratio = 10/2 = 5.0
        )
        ind = ni._analyse(packets)
        assert ind.arp_monitor_suspected is True
        assert ind.arp_reply_ratio > 3.0

    def test_arp_monitor_not_triggered_with_balanced_traffic(self):
        """Equal requests and replies (ratio ≈ 1) must not flag arp monitoring."""
        packets = [_arp_request_pkt(), _arp_reply_pkt()] * 4
        ind = ni._analyse(packets)
        assert ind.arp_monitor_suspected is False

    def test_arp_monitor_not_triggered_with_few_replies(self):
        """High ratio but <5 total replies must not flag."""
        packets = [_arp_reply_pkt(), _arp_reply_pkt()]   # 2 replies, 0 requests
        ind = ni._analyse(packets)
        assert ind.arp_monitor_suspected is False

    def test_multiple_indicators_at_once(self):
        """All indicators can be detected in a single packet list."""
        packets = [
            _eapol_pkt(),
            _stp_pkt(),
            _quic_pkt(),
            _edr_pkt(dst_ip="35.82.10.1"),
        ] + [_arp_reply_pkt()] * 10

        ind = ni._analyse(packets)
        assert ind.dot1x_detected      is True
        assert ind.managed_switch      is True
        assert ind.quic_detected       is True
        assert ind.edr_suspected       is True
        assert ind.arp_monitor_suspected is True


# ── scan() ────────────────────────────────────────────────────────────────────

class TestScan:
    def setup_method(self):
        """Reset cache before each test."""
        with ni._cache_lock:
            ni._cache = (None, 0.0)

    def test_returns_dict_with_all_keys(self, monkeypatch):
        """scan() must always return a dict with all expected keys."""
        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(_scapy_stub, "sniff", MagicMock(return_value=[]))
        monkeypatch.setattr(ni, "sniff", MagicMock(return_value=[]))

        result = ni.scan(duration=1)

        assert isinstance(result, dict)
        for key in ("dot1x", "quic", "arp_monitor", "managed_switch", "edr", "meta"):
            assert key in result

    def test_cache_is_returned_on_second_call(self, monkeypatch):
        """A second call within the TTL must return the cached result."""
        call_count = [0]
        original_sniff = MagicMock(return_value=[])

        def _counting_sniff(*a, **kw):
            call_count[0] += 1
            return []

        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", _counting_sniff)

        ni.scan(duration=1)
        ni.scan(duration=1)

        assert call_count[0] == 1, "sniff() should only be called once (cache hit on second)"

    def test_force_bypasses_cache(self, monkeypatch):
        """force=True must re-run the sniff even within the TTL window."""
        call_count = [0]

        def _counting_sniff(*a, **kw):
            call_count[0] += 1
            return []

        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", _counting_sniff)

        ni.scan(duration=1)
        ni.scan(duration=1, force=True)

        assert call_count[0] == 2, "force=True should bypass the cache"

    def test_graceful_degradation_when_scapy_unavailable(self, monkeypatch):
        """When _SCAPY_OK is False, scan() must return an error indicator, not raise."""
        monkeypatch.setattr(ni, "_SCAPY_OK", False)
        with ni._cache_lock:
            ni._cache = (None, 0.0)

        result = ni.scan()

        assert "meta" in result
        assert result["meta"]["error"] != ""

    def test_permission_error_captured_in_meta(self, monkeypatch):
        """PermissionError from sniff must be caught and reported in meta.error."""
        def _raise_perm(*a, **kw):
            raise PermissionError("Operation not permitted")

        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", _raise_perm)

        result = ni.scan(duration=1)

        assert "Permission" in result["meta"]["error"]

    def test_eapol_packet_produces_high_dot1x_risk(self, monkeypatch):
        """A scan that sees EAPOL must return dot1x risk=high."""
        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", MagicMock(return_value=[_eapol_pkt()]))

        result = ni.scan(duration=1)

        assert result["dot1x"]["risk"] == "high"
        assert result["dot1x"]["detected"] is True

    def test_quic_packet_produces_medium_quic_risk(self, monkeypatch):
        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", MagicMock(return_value=[_quic_pkt()]))

        result = ni.scan(duration=1)

        assert result["quic"]["risk"] == "medium"

    def test_duration_param_is_respected(self, monkeypatch):
        """The duration argument should be forwarded to sniff(timeout=...)."""
        sniff_kwargs = {}

        def _capture_sniff(*a, **kw):
            sniff_kwargs.update(kw)
            return []

        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", _capture_sniff)

        ni.scan(duration=7)

        assert sniff_kwargs.get("timeout") == 7

    def test_cache_is_thread_safe(self, monkeypatch):
        """Concurrent scans must not corrupt the cache (basic race check)."""
        monkeypatch.setattr(ni, "_SCAPY_OK", True)
        monkeypatch.setattr(ni, "sniff", MagicMock(return_value=[]))

        results = []
        errors  = []

        def _worker():
            try:
                results.append(ni.scan(duration=1, force=True))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"Thread errors: {errors}"
        assert len(results) == 10
        for r in results:
            assert "dot1x" in r
