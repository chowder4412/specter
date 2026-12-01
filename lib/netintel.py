"""
netintel.py — Passive network intelligence for Specter.

Performs a short passive capture on the default interface and analyses the
traffic to detect security controls present on the network.  No packets are
injected — this is purely a read-only sniff.

Indicators detected
-------------------
802.1X / NAC
    EAPOL (EtherType 0x888e) frames indicate that at least one device on the
    segment is authenticating via 802.1X.  This strongly suggests NAC is
    enforced — ARP poisoning will fail unless you are already on an
    authenticated port.

QUIC / HTTP3
    UDP traffic to port 443 from any host indicates the network carries QUIC.
    Our iptables QUIC-blocking rule will force downgrade, but its presence
    tells you targets are using modern browsers.

ARP monitoring
    Excessive ARP reply traffic (more replies than requests, or replies from
    hosts that weren't queried) is characteristic of arpwatch, XArp, or
    switch-level DAI telemetry.  If detected, your ARP poison packets may
    already be logged.

Active EDR telemetry beacons
    CrowdStrike, SentinelOne, and Defender all beacon home on specific ports
    and IPs.  We look for TCP SYN traffic to known EDR cloud endpoints.
    Presence means endpoint agents are active — behavioural detection is live.

Managed switch / STP
    IEEE 802.1D STP BPDU frames (dst 01:80:c2:00:00:00) indicate managed
    switching infrastructure — likely supports DAI and port security.

Results are cached for 60 seconds so repeated API calls don't re-sniff.
"""
import logging
import os
import sys
import time
import threading
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# ── Optional scapy import ────────────────────────────────────────────────────
# netintel degrades gracefully if scapy is not installed or sniffing requires
# privileges — it returns unknown/undetected rather than crashing.
try:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import sniff, Ether, IP, UDP, TCP, ARP as ScapyARP, conf as scapy_conf
    _SCAPY_OK = True
except ImportError:
    _SCAPY_OK = False
    logger.warning("scapy not available — netintel will return unknown indicators")


# ── Known EDR cloud endpoint ranges (sampled — not exhaustive) ──────────────
# These are the primary cloud C2/telemetry destinations for major EDR vendors.
# Presence of TCP traffic to these IPs/ranges strongly suggests an active agent.
_EDR_BEACONS = {
    # CrowdStrike Falcon — ts01-b.cloudsink.net and friends
    "lfodown01-b.cloudsink.net", "ts01-b.cloudsink.net",
    # Identified CrowdStrike IP ranges (BGP announced by AS54115)
    "35.82.", "44.234.", "52.43.", "54.148.",
    # SentinelOne management — *.sentinelone.net
    "sentinelone.net",
    # Microsoft Defender ATP — *.wdatp.microsoft.com
    "wdatp.microsoft.com", "winatp-gw-", "eu.winatp",
    # Defender generic telemetry
    "events.data.microsoft.com", "settings-win.data.microsoft.com",
}

# EDR destination TCP ports (telemetry / agent comms)
_EDR_PORTS = {443, 8443, 3001}

# Sniff duration in seconds — short enough to be non-disruptive
_SNIFF_DURATION = 12

# Cache: (result_dict, timestamp)
_cache: tuple[Optional[dict], float] = (None, 0.0)
_cache_ttl = 60.0
_cache_lock = threading.Lock()


# ── Indicator dataclass ───────────────────────────────────────────────────────

@dataclass
class NetworkIndicators:
    """Collected intelligence about network security controls."""

    # 802.1X NAC
    dot1x_detected:      bool = False
    dot1x_frame_count:   int  = 0

    # QUIC / HTTP3
    quic_detected:       bool = False
    quic_flows:          int  = 0

    # ARP monitoring / DAI
    arp_monitor_suspected: bool = False
    arp_reply_ratio:       float = 0.0   # replies / (requests + 1)

    # Managed switching (STP BPDUs)
    managed_switch:      bool = False

    # EDR beacons
    edr_suspected:       bool = False
    edr_hints:           list = field(default_factory=list)

    # Interface used
    interface:           str  = ""
    sniff_duration:      int  = _SNIFF_DURATION
    sniff_time:          float = 0.0
    error:               str  = ""

    def to_dict(self) -> dict:
        return {
            "dot1x": {
                "detected":    self.dot1x_detected,
                "frame_count": self.dot1x_frame_count,
                "risk":        "high" if self.dot1x_detected else "low",
                "label":       "802.1X / NAC detected — ARP poisoning may be blocked"
                               if self.dot1x_detected else
                               "No 802.1X detected on this segment",
            },
            "quic": {
                "detected":  self.quic_detected,
                "flows":     self.quic_flows,
                "risk":      "medium" if self.quic_detected else "low",
                "label":     "QUIC (HTTP/3) traffic present — QUIC blocking active"
                             if self.quic_detected else
                             "No QUIC traffic observed",
            },
            "arp_monitor": {
                "detected":    self.arp_monitor_suspected,
                "reply_ratio": round(self.arp_reply_ratio, 2),
                "risk":        "high" if self.arp_monitor_suspected else "low",
                "label":       "ARP monitoring suspected (arpwatch / DAI) — poison packets may be logged"
                               if self.arp_monitor_suspected else
                               "No ARP monitoring detected",
            },
            "managed_switch": {
                "detected": self.managed_switch,
                "risk":     "medium" if self.managed_switch else "low",
                "label":    "Managed switch detected (STP BPDUs) — DAI / port security possible"
                            if self.managed_switch else
                            "No managed switch BPDUs observed",
            },
            "edr": {
                "detected": self.edr_suspected,
                "hints":    self.edr_hints,
                "risk":     "high" if self.edr_suspected else "low",
                "label":    f"EDR telemetry beacons detected ({', '.join(self.edr_hints[:2])})"
                            if self.edr_suspected else
                            "No EDR beacon traffic detected",
            },
            "meta": {
                "interface":       self.interface,
                "sniff_duration":  self.sniff_duration,
                "sniff_time":      self.sniff_time,
                "error":           self.error,
            },
        }


# ── Packet analysis ───────────────────────────────────────────────────────────

def _analyse(packets) -> NetworkIndicators:
    ind = NetworkIndicators()
    arp_requests = 0
    arp_replies  = 0

    for pkt in packets:
        # ── 802.1X EAPOL ─────────────────────────────────────────────────
        if Ether in pkt and pkt[Ether].type == 0x888e:
            ind.dot1x_detected = True
            ind.dot1x_frame_count += 1

        # ── STP BPDUs (managed switch) ────────────────────────────────────
        if Ether in pkt and pkt[Ether].dst == "01:80:c2:00:00:00":
            ind.managed_switch = True

        # ── QUIC (UDP/443) ────────────────────────────────────────────────
        if UDP in pkt and pkt[UDP].dport == 443:
            ind.quic_detected = True
            ind.quic_flows += 1

        # ── ARP ratio ────────────────────────────────────────────────────
        if ScapyARP in pkt:
            if pkt[ScapyARP].op == 1:
                arp_requests += 1
            elif pkt[ScapyARP].op == 2:
                arp_replies += 1

        # ── EDR beacons ───────────────────────────────────────────────────
        if IP in pkt and TCP in pkt:
            dst_ip   = pkt[IP].dst
            dst_port = pkt[TCP].dport
            if dst_port in _EDR_PORTS:
                for hint in _EDR_BEACONS:
                    if hint in dst_ip:
                        if hint not in ind.edr_hints:
                            ind.edr_hints.append(hint)
                        ind.edr_suspected = True

    # ARP reply ratio: significantly more replies than requests → monitoring
    ind.arp_reply_ratio = arp_replies / (arp_requests + 1)
    if ind.arp_reply_ratio > 3.0 and arp_replies > 5:
        ind.arp_monitor_suspected = True

    return ind


# ── Public API ────────────────────────────────────────────────────────────────

def scan(duration: int = _SNIFF_DURATION, force: bool = False) -> dict:
    """
    Run a passive network intelligence scan and return a dict of indicators.

    Results are cached for 60 seconds.  Pass force=True to bypass the cache.

    Args:
        duration: Seconds to sniff (default 12).
        force:    Ignore cache and re-scan.

    Returns:
        Dict from NetworkIndicators.to_dict()
    """
    global _cache

    with _cache_lock:
        cached_result, cached_at = _cache
        if not force and cached_result and (time.time() - cached_at) < _cache_ttl:
            logger.debug("netintel: returning cached result")
            return cached_result

    ind = NetworkIndicators(sniff_duration=duration)

    if not _SCAPY_OK:
        ind.error = "scapy not installed — install with: pip install scapy"
        result = ind.to_dict()
        with _cache_lock:
            _cache = (result, time.time())
        return result

    try:
        iface = str(scapy_conf.iface)
        ind.interface = iface
        t0 = time.time()
        logger.info("netintel: sniffing on %s for %ds", iface, duration)

        packets = sniff(
            iface=iface,
            timeout=duration,
            store=True,
            filter="ether proto 0x888e or arp or (udp port 443) or "
                   "(tcp and (dst port 443 or dst port 8443 or dst port 3001)) or "
                   "ether dst 01:80:c2:00:00:00",
        )

        ind.sniff_time = round(time.time() - t0, 1)
        ind = _analyse(packets)
        ind.interface = iface
        ind.sniff_duration = duration
        ind.sniff_time = round(time.time() - t0, 1)

        logger.info(
            "netintel complete — 802.1x=%s QUIC=%s ARP-mon=%s switch=%s EDR=%s",
            ind.dot1x_detected, ind.quic_detected,
            ind.arp_monitor_suspected, ind.managed_switch, ind.edr_suspected,
        )

    except PermissionError:
        ind.error = "Permission denied — run as root or grant CAP_NET_RAW"
    except Exception as exc:
        logger.exception("netintel scan failed: %s", exc)
        ind.error = str(exc)

    result = ind.to_dict()
    with _cache_lock:
        _cache = (result, time.time())
    return result
