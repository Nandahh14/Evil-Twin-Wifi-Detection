"""
Behavior-Aware Fake Wi-Fi Hotspot Detection System
Backend — Flask API + Behavioral Risk Scoring Engine

Implements the weighted risk model from the research proposal:
    R = Σ(wi · fi)   where fi ∈ [0,1], Σwi = 1

Features:
    f1 — BSSID Instability Score
    f2 — Signal Strength Entropy (RSSI variability)
    f3 — DHCP Response Timing Deviation
    f4 — DNS Resolution Inconsistency Score
    f5 — TLS Certificate Anomaly Score
    f6 — Passive Gateway OS Fingerprint Deviation
    f7 — Adaptive Baseline Deviation Score      [NEW]
    f8 — Multi-AP SSID Correlation Score        [NEW]
"""

from flask import Flask, jsonify, request
from flask_cors import CORS
import subprocess
import tempfile
import os
import socket
import ssl
import time
import pywifi
from pywifi import const
import statistics
import math
from collections import defaultdict, deque
from datetime import datetime
from dataclasses import dataclass, field
from typing import Optional

app = Flask(__name__)
CORS(app)

# ─── Weight Assignment
# Extended to include new features; weights renormalized so Σwi = 1.0
WEIGHTS = {
    "tls": 0.26,  # f5 — strongest MITM indicator
    "os": 0.21,  # f6 — rogue infrastructure indicator
    "dns": 0.17,  # f4 — traffic manipulation
    "baseline": 0.12,  # f7 — adaptive learned baseline deviation  [NEW]
    "multi_ap": 0.10,  # f8 — cross-AP inconsistency               [NEW]
    "dhcp": 0.07,  # f3 — lightweight rogue setup
    "bssid": 0.04,  # f1 — spoofing/redeployment
    "rssi": 0.03,  # f2 — environmental noise, lowest weight
}

assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9, "Weights must sum to 1.0"

# Classification threshold τ (calibrated)
TAU = 0.45

# Minimum observations before baseline is considered "trained"
BASELINE_MIN_SAMPLES = 8

# ─── In-memory state ──────────────────────────────────────────────────────────
# ─── In-memory state ──────────────────────────────────────────────────────────
bssid_history = defaultdict(lambda: deque(maxlen=50))  # ssid → [bssid, ...]
rssi_history = defaultdict(lambda: deque(maxlen=30))  # ssid → [signal, ...]
analysis_cache = {}  # ssid → last analysis result

# ─── Result caches (prevent score drift from repeated live network probes) ────
# Each entry: (timestamp: float, score, summary, data)
_dns_cache: dict[str, tuple] = {}
_tls_cache: dict[str, tuple] = {}
_dhcp_cache: dict[str, tuple] = {}

DNS_CACHE_TTL = 60  # seconds — DNS results are stable within a minute
TLS_CACHE_TTL = 120  # seconds — certs don't rotate mid-session
DHCP_CACHE_TTL = 30  # seconds — gateway RTT is stable short-term

# ═══════════════════════════════════════════════════════════════════════════════
#  ADAPTIVE BASELINE LEARNING
#  Uses Welford's online algorithm for numerically stable mean/variance.
#  One BaselineProfile is maintained per SSID.
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class WelfordAccumulator:
    """Welford's online algorithm — tracks mean and M2 incrementally."""
    n: int = 0
    mean: float = 0.0
    M2: float = 0.0  # sum of squared deviations

    def update(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        delta2 = x - self.mean
        self.M2 += delta * delta2

    @property
    def variance(self) -> float:
        return self.M2 / (self.n - 1) if self.n > 1 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def is_ready(self) -> bool:
        return self.n >= BASELINE_MIN_SAMPLES

    def zscore(self, x: float) -> float:
        """Returns |z| = |x - μ| / σ, or 0 if not ready / σ = 0."""
        if not self.is_ready() or self.std == 0:
            return 0.0
        return abs(x - self.mean) / self.std

    def to_dict(self) -> dict:
        return {
            "samples": self.n,
            "mean": round(self.mean, 3),
            "std": round(self.std, 3),
            "trained": self.is_ready(),
        }


@dataclass
class BaselineProfile:
    """
    Per-SSID learned baseline.  Each metric has its own Welford accumulator.
    Metrics tracked:
        rssi_signal   — signal strength (%)
        dhcp_rtt      — gateway RTT used as DHCP timing proxy (ms)
        dns_anomaly   — fraction of anomalous DNS resolutions [0,1]
        os_ttl        — average gateway TTL
    """
    rssi_signal: WelfordAccumulator = field(default_factory=WelfordAccumulator)
    dhcp_rtt: WelfordAccumulator = field(default_factory=WelfordAccumulator)
    dns_anomaly: WelfordAccumulator = field(default_factory=WelfordAccumulator)
    os_ttl: WelfordAccumulator = field(default_factory=WelfordAccumulator)

    # Track which BSSIDs have been seen for this SSID (feeds multi-AP logic too)
    known_bssids: set = field(default_factory=set)

    def update(
        self,
        rssi: Optional[float]=None,
        dhcp_rtt: Optional[float]=None,
        dns_anomaly: Optional[float]=None,
        os_ttl: Optional[float]=None,
        bssid: Optional[str]=None,
    ) -> None:
        if rssi        is not None: self.rssi_signal.update(rssi)
        if dhcp_rtt    is not None: self.dhcp_rtt.update(dhcp_rtt)
        if dns_anomaly is not None: self.dns_anomaly.update(dns_anomaly)
        if os_ttl      is not None: self.os_ttl.update(os_ttl)
        if bssid       is not None: self.known_bssids.add(bssid)

    def compute_deviation_score(
        self,
        rssi: Optional[float]=None,
        dhcp_rtt: Optional[float]=None,
        dns_anomaly: Optional[float]=None,
        os_ttl: Optional[float]=None,
        theta: float=2.5,
    ) -> tuple[float, dict]:
        """
        Compute a composite baseline deviation score.
        Each metric contributes equally; score = mean(min(1, |z|/θ)).
        Returns (score ∈ [0,1], detail_dict).
        """
        contributions = {}
        scores = []

        metrics = {
            "rssi_signal": (self.rssi_signal, rssi, "Signal (%)"),
            "dhcp_rtt": (self.dhcp_rtt, dhcp_rtt, "DHCP RTT (ms)"),
            "dns_anomaly": (self.dns_anomaly, dns_anomaly, "DNS anomaly rate"),
            "os_ttl": (self.os_ttl, os_ttl, "Gateway TTL"),
        }

        for key, (acc, val, label) in metrics.items():
            if val is None or not acc.is_ready():
                contributions[key] = {
                    "label": label,
                    "value": val,
                    "baseline": acc.to_dict(),
                    "zscore": None,
                    "score": None,
                    "status": "learning" if not acc.is_ready() else "no_data",
                }
                continue

            z = acc.zscore(val)
            s = min(1.0, z / theta)
            scores.append(s)
            contributions[key] = {
                "label": label,
                "value": round(val, 3),
                "baseline": acc.to_dict(),
                "zscore": round(z, 3),
                "score": round(s, 3),
                "status": "anomalous" if s > 0.5 else "normal",
            }

        composite = round(sum(scores) / len(scores), 4) if scores else 0.0
        return composite, contributions


# Global baseline store: ssid → BaselineProfile
baselines: dict[str, BaselineProfile] = defaultdict(BaselineProfile)

# ═══════════════════════════════════════════════════════════════════════════════
#  MULTI-AP SSID CORRELATION
#  Tracks every AP (BSSID) seen for a given SSID and stores per-BSSID
#  behavioral snapshots. Divergence across APs elevates risk.
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class APSnapshot:
    """Behavioral snapshot for a single BSSID."""
    bssid: str
    first_seen: str = field(default_factory=lambda: datetime.now().isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now().isoformat())
    rssi_samples: list = field(default_factory=list)  # raw signal values
    dhcp_rtts: list = field(default_factory=list)  # raw RTT values
    os_ttls: list = field(default_factory=list)  # raw TTL values
    dns_scores: list = field(default_factory=list)  # raw [0,1] DNS scores
    tls_scores: list = field(default_factory=list)  # raw [0,1] TLS scores

    # Summaries (recomputed on each update)
    mean_rssi: Optional[float] = None
    mean_dhcp_rtt: Optional[float] = None
    mean_os_ttl: Optional[float] = None
    inferred_os: Optional[str] = None
    mean_dns_score: Optional[float] = None
    mean_tls_score: Optional[float] = None

    def record(
        self,
        rssi: Optional[float]=None,
        dhcp_rtt: Optional[float]=None,
        os_ttl: Optional[float]=None,
        inferred_os: Optional[str]=None,
        dns_score: Optional[float]=None,
        tls_score: Optional[float]=None,
    ) -> None:
        self.last_seen = datetime.now().isoformat()
        if rssi       is not None:
            self.rssi_samples.append(rssi)
            self.mean_rssi = round(statistics.mean(self.rssi_samples[-20:]), 2)
        if dhcp_rtt   is not None:
            self.dhcp_rtts.append(dhcp_rtt)
            self.mean_dhcp_rtt = round(statistics.mean(self.dhcp_rtts[-20:]), 2)
        if os_ttl     is not None:
            self.os_ttls.append(os_ttl)
            self.mean_os_ttl = round(statistics.mean(self.os_ttls[-20:]), 2)
        if inferred_os is not None:
            self.inferred_os = inferred_os
        if dns_score  is not None:
            self.dns_scores.append(dns_score)
            self.mean_dns_score = round(statistics.mean(self.dns_scores[-20:]), 3)
        if tls_score  is not None:
            self.tls_scores.append(tls_score)
            self.mean_tls_score = round(statistics.mean(self.tls_scores[-20:]), 3)

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "observations": len(self.rssi_samples),
            "mean_rssi": self.mean_rssi,
            "mean_dhcp_rtt": self.mean_dhcp_rtt,
            "mean_os_ttl": self.mean_os_ttl,
            "inferred_os": self.inferred_os,
            "mean_dns_score": self.mean_dns_score,
            "mean_tls_score": self.mean_tls_score,
        }


class MultiAPCorrelator:
    """
    Maintains per-SSID collections of APSnapshots.
    Computes a divergence score by comparing behavioral metrics across APs.

    Divergence dimensions:
        D1 — OS fingerprint mismatch  (categorical)
        D2 — DHCP RTT spread          (IQR / median, capped)
        D3 — DNS score spread         (max − min)
        D4 — TLS score spread         (max − min)
        D5 — RSSI spread              (std across APs)
    """

    def __init__(self):
        # ssid → {bssid → APSnapshot}
        self._store: dict[str, dict[str, APSnapshot]] = defaultdict(dict)

    def get_or_create(self, ssid: str, bssid: str) -> APSnapshot:
        if bssid not in self._store[ssid]:
            self._store[ssid][bssid] = APSnapshot(bssid=bssid)
        return self._store[ssid][bssid]

    def record(
        self,
        ssid: str,
        bssid: str,
        rssi: Optional[float]=None,
        dhcp_rtt: Optional[float]=None,
        os_ttl: Optional[float]=None,
        inferred_os: Optional[str]=None,
        dns_score: Optional[float]=None,
        tls_score: Optional[float]=None,
    ) -> None:
        snap = self.get_or_create(ssid, bssid)
        snap.record(
            rssi=rssi, dhcp_rtt=dhcp_rtt, os_ttl=os_ttl,
            inferred_os=inferred_os, dns_score=dns_score, tls_score=tls_score,
        )

    def compute_divergence(self, ssid: str) -> tuple[float, dict]:
        """
        Returns (divergence_score ∈ [0,1], detail_dict).
        Requires at least 2 BSSIDs with data to produce a meaningful score.
        """
        aps = list(self._store.get(ssid, {}).values())

        if len(aps) < 2:
            return 0.0, {
                "ap_count": len(aps),
                "bssids": [a.to_dict() for a in aps],
                "divergences": {},
                "status": "single_ap" if len(aps) == 1 else "no_data",
                "note": "Need ≥2 APs with the same SSID for correlation.",
            }

        divergences = {}
        scores = []

        # D1 — OS fingerprint mismatch (categorical)
        os_labels = [a.inferred_os for a in aps if a.inferred_os]
        if len(os_labels) >= 2:
            unique_os = len(set(os_labels))
            d1 = min(1.0, (unique_os - 1) / max(1, len(os_labels) - 1))
            divergences["os_mismatch"] = {
                "label": "OS Fingerprint Mismatch",
                "values": os_labels,
                "unique": unique_os,
                "score": round(d1, 3),
                "flagged": d1 > 0,
            }
            scores.append(d1)

        # D2 — DHCP RTT spread (IQR / median, normalized)
        dhcp_vals = [a.mean_dhcp_rtt for a in aps if a.mean_dhcp_rtt is not None]
        if len(dhcp_vals) >= 2:
            dhcp_sorted = sorted(dhcp_vals)
            median = statistics.median(dhcp_vals)
            q1 = dhcp_sorted[len(dhcp_sorted) // 4]
            q3 = dhcp_sorted[(3 * len(dhcp_sorted)) // 4]
            iqr = q3 - q1
            d2 = min(1.0, iqr / max(median, 1) / 2.0)  # IQR > 2× median → score 1
            divergences["dhcp_spread"] = {
                "label": "DHCP RTT Spread",
                "values": [round(v, 1) for v in dhcp_vals],
                "iqr": round(iqr, 2),
                "median": round(median, 2),
                "score": round(d2, 3),
                "flagged": d2 > 0.4,
            }
            scores.append(d2)

        # D3 — DNS anomaly score spread
        dns_vals = [a.mean_dns_score for a in aps if a.mean_dns_score is not None]
        if len(dns_vals) >= 2:
            d3 = min(1.0, max(dns_vals) - min(dns_vals))
            divergences["dns_spread"] = {
                "label": "DNS Score Spread",
                "values": [round(v, 3) for v in dns_vals],
                "spread": round(d3, 3),
                "score": round(d3, 3),
                "flagged": d3 > 0.3,
            }
            scores.append(d3)

        # D4 — TLS anomaly score spread
        tls_vals = [a.mean_tls_score for a in aps if a.mean_tls_score is not None]
        if len(tls_vals) >= 2:
            d4 = min(1.0, max(tls_vals) - min(tls_vals))
            divergences["tls_spread"] = {
                "label": "TLS Score Spread",
                "values": [round(v, 3) for v in tls_vals],
                "spread": round(d4, 3),
                "score": round(d4, 3),
                "flagged": d4 > 0.3,
            }
            scores.append(d4)

        # D5 — RSSI spread across APs (std, normalized)
        rssi_vals = [a.mean_rssi for a in aps if a.mean_rssi is not None]
        if len(rssi_vals) >= 2:
            rssi_std = statistics.stdev(rssi_vals)
            d5 = min(1.0, rssi_std / 30.0)  # std > 30% → score 1
            divergences["rssi_spread"] = {
                "label": "RSSI Spread Across APs",
                "values": [round(v, 1) for v in rssi_vals],
                "std": round(rssi_std, 2),
                "score": round(d5, 3),
                "flagged": d5 > 0.4,
            }
            scores.append(d5)

        composite = round(sum(scores) / len(scores), 4) if scores else 0.0

        return composite, {
            "ap_count": len(aps),
            "bssids": [a.to_dict() for a in aps],
            "divergences": divergences,
            "status": "analyzed",
        }

    def get_ap_list(self, ssid: str) -> list[dict]:
        return [a.to_dict() for a in self._store.get(ssid, {}).values()]

    def get_all_ssids(self) -> list[str]:
        return list(self._store.keys())


# Global correlator instance
correlator = MultiAPCorrelator()

# ─── Utilities ────────────────────────────────────────────────────────────────


def run_cmd(cmd, timeout=10):
    try:
        result = subprocess.check_output(
            cmd, shell=True, timeout=timeout,
            stderr=subprocess.DEVNULL
        ).decode(errors="ignore")
        return result
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        return ""


def clamp01(value):
    return max(0.0, min(1.0, float(value)))


def zscore_normalize(value, mean, std, theta=2.0):
    if std == 0:
        return 0.0
    z = abs(value - mean) / std
    return clamp01(z / theta)

# ─── Wi-Fi Scanning ───────────────────────────────────────────────────────────


_wifi = pywifi.PyWiFi()
_iface = _wifi.interfaces()[0]


def get_wifi_networks(retries=2):
    try:
        _iface.scan()
        time.sleep(2.5)

        results = _iface.scan_results()

        if not results and retries > 0:
            time.sleep(2)
            return get_wifi_networks(retries - 1)

        seen = {}

        for ap in results:
            ssid = ap.ssid.strip()
            if not ssid:
                continue

            signal = _dbm_to_percent(ap.signal)
            bssid = ap.bssid.strip() if ap.bssid else "Unknown"
            auth = _auth_label(ap.akm)

            # Track history for behavioral analysis
            bssid_history[ssid].append(bssid)
            rssi_history[ssid].append(signal)

            # Update baseline RSSI with each scan observation
            baselines[ssid].update(rssi=float(signal), bssid=bssid)

            # Register AP with correlator (RSSI only at scan time;
            # other metrics are filled in during full analysis)
            correlator.record(ssid=ssid, bssid=bssid, rssi=float(signal))

            net = {
                "ssid": ssid,
                "bssid": bssid,
                "signal": signal,
                "auth": auth,
                "strength": "Excellent" if signal > 75 else "Good" if signal > 50 else "Weak",
                "risk": analysis_cache.get(ssid, {}).get("risk_score", None),
                "verdict": analysis_cache.get(ssid, {}).get("verdict", None),
                # Expose how many APs share this SSID
                "ap_count": len(correlator.get_ap_list(ssid)),
            }

            if ssid not in seen or signal > seen[ssid]["signal"]:
                seen[ssid] = net

        return sorted(seen.values(), key=lambda x: x["signal"], reverse=True)

    except Exception as e:
        print(f"[pywifi scan error] {e}")
        return []


def _dbm_to_percent(dbm):
    if dbm >= -50: return 100
    if dbm <= -100: return 0
    return round((dbm + 100) * 2)


def _auth_label(akm_list):
    if not akm_list:
        return "Open"
    akm = akm_list[0]
    return {
        const.AKM_TYPE_NONE: "Open",
        const.AKM_TYPE_WPA: "WPA",
        const.AKM_TYPE_WPAPSK: "WPA-Personal",
        const.AKM_TYPE_WPA2: "WPA2-Enterprise",
        const.AKM_TYPE_WPA2PSK: "WPA2-Personal",
    }.get(akm, "WPA2-Personal")


def get_connected_wifi():
    result = run_cmd("netsh wlan show interfaces")
    info = {"ssid": None, "bssid": None, "signal": None, "speed": None}
    for line in result.split("\n"):
        line = line.strip()
        if line.startswith("SSID") and "BSSID" not in line:
            info["ssid"] = line.split(":", 1)[1].strip()
        elif line.startswith("BSSID"):
            info["bssid"] = line.split(":", 1)[1].strip()
        elif "Signal" in line:
            try:
                info["signal"] = int(line.split(":", 1)[1].strip().replace("%", ""))
            except ValueError:
                pass
        elif "Receive rate" in line:
            info["speed"] = line.split(":", 1)[1].strip()
    return info


def get_saved_profiles():
    result = run_cmd("netsh wlan show profiles")
    profiles = []
    for line in result.split("\n"):
        line = line.strip()
        if "All User Profile" in line:
            ssid = line.split(":", 1)[1].strip()
            if ssid:
                profiles.append(ssid)
    return profiles

# ─── Feature Extraction Functions ─────────────────────────────────────────────


def compute_f1_bssid_instability(ssid):
    history = list(bssid_history.get(ssid, []))
    if len(history) < 2:
        return 0.0, "Insufficient data (need more scans)", len(history)

    changes = sum(1 for i in range(1, len(history)) if history[i] != history[i - 1])
    change_rate = changes / (len(history) - 1)
    score = clamp01(change_rate * 2)
    detail = f"{changes} BSSID change(s) in {len(history)} observations"
    return score, detail, len(history)


def compute_f2_rssi_entropy(ssid):
    history = list(rssi_history.get(ssid, []))
    if len(history) < 3:
        return 0.0, "Insufficient RSSI history", len(history)

    mean_rssi = statistics.mean(history)
    std_rssi = statistics.stdev(history) if len(history) > 1 else 0

    score = clamp01(std_rssi / 24.0)
    detail = f"RSSI mean={mean_rssi:.1f}%, std={std_rssi:.1f}% over {len(history)} samples"
    return score, detail, round(std_rssi, 2)


def compute_f3_dhcp_timing(gateway_ip=None):
    if not gateway_ip:
        result = run_cmd("ipconfig")
        for line in result.split("\n"):
            if "Default Gateway" in line and ":" in line:
                val = line.split(":", 1)[1].strip()
                if val:
                    gateway_ip = val
                    break

    if not gateway_ip:
        return 0.2, "Gateway not detected", None

    # Return cached result if still fresh — avoids RTT jitter causing score drift
    cached = _dhcp_cache.get(gateway_ip)
    if cached and (time.time() - cached[0]) < DHCP_CACHE_TTL:
        score, detail, data = cached[1], cached[2], cached[3]
        return score, detail + " (cached)", data

    # 5 pings instead of 3 — more samples reduce per-call jitter
    rtts = []
    for _ in range(5):
        result = run_cmd(f"ping -n 1 -w 500 {gateway_ip}", timeout=3)
        for line in result.split("\n"):
            if "time=" in line.lower() or "time<" in line.lower():
                try:
                    if "time<" in line.lower():
                        rtts.append(1.0)
                    else:
                        ms = float(line.lower().split("time=")[1].split("ms")[0].strip())
                        rtts.append(ms)
                except:
                    pass

    if not rtts:
        return 0.1, f"Gateway {gateway_ip} unreachable", None

    avg_rtt = statistics.mean(rtts)

    if avg_rtt < 15:
        score = clamp01((15 - avg_rtt) / 15)
        detail = f"Unusually fast gateway response: {avg_rtt:.1f}ms (suspicious < 15ms)"
    else:
        score = zscore_normalize(avg_rtt, mean=80, std=30, theta=3.0)
        detail = f"Gateway RTT: {avg_rtt:.1f}ms"

    _dhcp_cache[gateway_ip] = (time.time(), score, detail, round(avg_rtt, 1))
    return score, detail, round(avg_rtt, 1)


def compute_f4_dns_consistency():
    # Cache keyed on "_global" — DNS probe results don't vary per SSID,
    # only per network. Caching for 60s prevents CDN anycast jitter from
    # causing score drift on repeated scans of the same network.
    cached = _dns_cache.get("_global")
    if cached and (time.time() - cached[0]) < DNS_CACHE_TTL:
        score, summary, details = cached[1], cached[2], cached[3]
        return score, summary + " (cached)", details

    test_domains = [
        ("google.com", ["142.250.", "172.217.", "216.58.","172.253."]),
        ("cloudflare.com", ["104.16.", "104.17.", "172.64."]),
        ("microsoft.com", ["20.", "13.", "40.", "150.171."]),
    ]

    anomalies = 0
    details = []

    for domain, expected_prefixes in test_domains:
        try:
            resolved = socket.gethostbyname(domain)
            if not any(resolved.startswith(p) for p in expected_prefixes):
                anomalies += 1
                details.append(f"{domain} → {resolved} (UNEXPECTED)")
            else:
                details.append(f"{domain} → {resolved} ✓")
        except socket.gaierror:
            anomalies += 1
            details.append(f"{domain} → resolution failed (SUSPICIOUS)")

    score = clamp01(anomalies / len(test_domains))
    summary = f"{anomalies}/{len(test_domains)} DNS anomalies detected"
    _dns_cache["_global"] = (time.time(), score, summary, details)
    return score, summary, details


def compute_f5_tls_certificate(domains=None):
    if domains is None:
        domains = ["google.com", "cloudflare.com"]

    cache_key = ",".join(sorted(domains))
    cached = _tls_cache.get(cache_key)
    if cached and (time.time() - cached[0]) < TLS_CACHE_TTL:
        score, summary, issues = cached[1], cached[2], cached[3]
        return score, summary + " (cached)", issues

    issues = []
    total = 0

    for domain in domains:
        total += 1
        try:
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(
                socket.create_connection((domain, 443), timeout=5),
                server_hostname=domain
            )
            cert = conn.getpeercert()
            conn.close()

            expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            if datetime.utcnow() > expires:
                issues.append(f"{domain}: certificate EXPIRED")
            else:
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                if issuer.get("commonName") == subject.get("commonName"):
                    issues.append(f"{domain}: SELF-SIGNED certificate")

        except ssl.SSLCertVerificationError as e:
            issues.append(f"{domain}: CERT VERIFICATION FAILED — {str(e)[:60]}")
        except ssl.SSLError as e:
            issues.append(f"{domain}: TLS ERROR — {str(e)[:60]}")
        except (socket.timeout, ConnectionRefusedError, OSError):
            issues.append(f"{domain}: connection timeout (network blocked?)")
            total -= 1

    if total == 0:
        return 0.0, "No TLS checks possible (no internet?)", []

    score = clamp01(len(issues) / total)
    summary = f"{len(issues)} TLS issue(s) detected across {total} domains"
    _tls_cache[cache_key] = (time.time(), score, summary, issues)
    return score, summary, issues


def compute_f6_os_fingerprint():
    result = run_cmd("ipconfig")
    gateway_ip = None
    for line in result.split("\n"):
        if "Default Gateway" in line and ":" in line:
            val = line.split(":", 1)[1].strip()
            if val:
                gateway_ip = val
                break

    if not gateway_ip:
        return 0.1, "No gateway found", None

    ping_result = run_cmd(f"ping -n 4 -w 1000 {gateway_ip}", timeout=8)

    ttls = []
    for line in ping_result.split("\n"):
        if "TTL=" in line.upper():
            try:
                ttl = int(line.upper().split("TTL=")[1].split()[0].strip())
                ttls.append(ttl)
            except:
                pass

    if not ttls:
        return 0.15, f"No TTL data from gateway {gateway_ip}", None

    avg_ttl = statistics.mean(ttls)
    ttl_std = statistics.stdev(ttls) if len(ttls) > 1 else 0

    if avg_ttl > 200:
        expected_os = "Cisco/Network Device (TTL≈255)"
        baseline_ttl = 255
    elif avg_ttl > 100:
        expected_os = "Windows (TTL≈128)"
        baseline_ttl = 128
    else:
        expected_os = "Linux/Unix (TTL≈64)"
        baseline_ttl = 64

    deviation = abs(avg_ttl - baseline_ttl)
    instability_score = clamp01(ttl_std / 10.0)
    deviation_score = clamp01(deviation / 30.0)
    score = max(instability_score, deviation_score)

    detail = (
        f"Gateway {gateway_ip} → avg TTL={avg_ttl:.1f}, "
        f"std={ttl_std:.1f} | Inferred OS: {expected_os}"
    )
    os_data = {
        "avg_ttl": round(avg_ttl, 1),
        "std_ttl": round(ttl_std, 2),
        "inferred_os": expected_os,
    }
    return score, detail, os_data

# ─── NEW: f7 — Adaptive Baseline Deviation ────────────────────────────────────


def compute_f7_baseline_deviation(
    ssid: str,
    rssi: Optional[float]=None,
    dhcp_rtt: Optional[float]=None,
    dns_anomaly: Optional[float]=None,
    os_ttl: Optional[float]=None,
) -> tuple[float, str, dict]:
    """
    f7 — Adaptive Baseline Deviation Score.
    Scores against the current baseline FIRST, then updates accumulators —
    so this observation doesn't shift the mean before its own z-score is computed.
    """
    profile = baselines[ssid]

    # Score against the EXISTING baseline before this observation is folded in
    score, contributions = profile.compute_deviation_score(
        rssi=rssi, dhcp_rtt=dhcp_rtt, dns_anomaly=dns_anomaly, os_ttl=os_ttl,
    )

    # Now update — future calls will benefit from this data point
    profile.update(
        rssi=rssi,
        dhcp_rtt=dhcp_rtt,
        dns_anomaly=dns_anomaly,
        os_ttl=os_ttl,
    )

    trained_count = sum(
        1 for c in contributions.values()
        if c.get("baseline", {}).get("trained", False)
    )
    total_metrics = len(contributions)

    if trained_count == 0:
        summary = f"Baseline learning in progress ({profile.rssi_signal.n}/{BASELINE_MIN_SAMPLES} RSSI samples)"
    elif trained_count < total_metrics:
        summary = f"Partial baseline ({trained_count}/{total_metrics} metrics trained) — score={score:.3f}"
    else:
        summary = f"Full baseline active — deviation score={score:.3f}"

    return clamp01(score), summary, contributions

# ─── NEW: f8 — Multi-AP SSID Correlation ──────────────────────────────────────


def compute_f8_multi_ap_correlation(
    ssid: str,
    bssid: str,
    dhcp_rtt: Optional[float]=None,
    os_ttl: Optional[float]=None,
    inferred_os: Optional[str]=None,
    dns_score: Optional[float]=None,
    tls_score: Optional[float]=None,
) -> tuple[float, str, dict]:
    """
    f8 — Multi-AP SSID Correlation Score.
    Records observations for the current BSSID and computes inter-AP divergence.
    Returns (score, summary, detail_dict).
    """
    # Feed observations into correlator
    correlator.record(
        ssid=ssid,
        bssid=bssid,
        dhcp_rtt=dhcp_rtt,
        os_ttl=os_ttl,
        inferred_os=inferred_os,
        dns_score=dns_score,
        tls_score=tls_score,
    )

    score, detail = correlator.compute_divergence(ssid)

    ap_count = detail.get("ap_count", 1)
    status = detail.get("status", "no_data")

    if status == "no_data":
        summary = "No APs observed yet"
    elif status == "single_ap":
        summary = "Only 1 AP detected — correlation requires ≥2 APs with the same SSID"
    else:
        flagged = sum(
            1 for d in detail.get("divergences", {}).values()
            if d.get("flagged", False)
        )
        summary = (
            f"{ap_count} APs sharing SSID — "
            f"{flagged} divergence flag(s) detected — score={score:.3f}"
        )

    return clamp01(score), summary, detail

# ─── Composite Risk Score ──────────────────────────────────────────────────────


def compute_risk_score(ssid: str, gateway_ip: Optional[str]=None) -> dict:
    """
    R = Σ(wi · fi)  with weights from WEIGHTS dict.
    Returns full analysis result dict including baseline and multi-AP data.
    """
    start = time.time()

    # ── Extract primitive features ────────────────────────────────────────────
    f1, f1_detail, f1_data = compute_f1_bssid_instability(ssid)
    f2, f2_detail, f2_data = compute_f2_rssi_entropy(ssid)
    f3, f3_detail, f3_data = compute_f3_dhcp_timing(gateway_ip)
    f4, f4_detail, f4_data = compute_f4_dns_consistency()
    f5, f5_detail, f5_data = compute_f5_tls_certificate()
    f6, f6_detail, f6_data = compute_f6_os_fingerprint()

    # ── Derive values for new features ───────────────────────────────────────
    current_rssi = rssi_history[ssid][-1] if rssi_history[ssid] else None
    current_bssid = bssid_history[ssid][-1] if bssid_history[ssid] else "Unknown"
    os_ttl_val = f6_data.get("avg_ttl")  if isinstance(f6_data, dict) else None
    inferred_os = f6_data.get("inferred_os") if isinstance(f6_data, dict) else None
    dns_score_val = f4
    tls_score_val = f5

    # ── f7: Adaptive Baseline Deviation ──────────────────────────────────────
    f7, f7_detail, f7_data = compute_f7_baseline_deviation(
        ssid=ssid,
        rssi=float(current_rssi) if current_rssi is not None else None,
        dhcp_rtt=f3_data,
        dns_anomaly=dns_score_val,
        os_ttl=os_ttl_val,
    )

    # ── f8: Multi-AP SSID Correlation ────────────────────────────────────────
    f8, f8_detail, f8_data = compute_f8_multi_ap_correlation(
        ssid=ssid,
        bssid=current_bssid,
        dhcp_rtt=f3_data,
        os_ttl=os_ttl_val,
        inferred_os=inferred_os,
        dns_score=dns_score_val,
        tls_score=tls_score_val,
    )

    # ── Assemble features dict ────────────────────────────────────────────────
    features = {
        "bssid": {
            "score": round(f1, 3), "weight": WEIGHTS["bssid"],
            "detail": f1_detail, "data": f1_data, "label": "BSSID Stability",
        },
        "rssi": {
            "score": round(f2, 3), "weight": WEIGHTS["rssi"],
            "detail": f2_detail, "data": f2_data, "label": "RSSI Variability",
        },
        "dhcp": {
            "score": round(f3, 3), "weight": WEIGHTS["dhcp"],
            "detail": f3_detail, "data": f3_data, "label": "DHCP Timing",
        },
        "dns": {
            "score": round(f4, 3), "weight": WEIGHTS["dns"],
            "detail": f4_detail, "data": f4_data, "label": "DNS Consistency",
        },
        "tls": {
            "score": round(f5, 3), "weight": WEIGHTS["tls"],
            "detail": f5_detail, "data": f5_data, "label": "TLS Certificate",
        },
        "os": {
            "score": round(f6, 3), "weight": WEIGHTS["os"],
            "detail": f6_detail, "data": f6_data, "label": "OS Fingerprint",
        },
        "baseline": {
            "score": round(f7, 3), "weight": WEIGHTS["baseline"],
            "detail": f7_detail, "data": f7_data, "label": "Adaptive Baseline Deviation",
        },
        "multi_ap": {
            "score": round(f8, 3), "weight": WEIGHTS["multi_ap"],
            "detail": f8_detail, "data": f8_data, "label": "Multi-AP Correlation",
        },
    }

    # ── Composite risk score ──────────────────────────────────────────────────
    R = sum(v["weight"] * v["score"] for v in features.values())
    R = round(R, 4)

    # Verdict
    if R >= TAU:
        verdict = "ROGUE"
        threat_lvl = "HIGH" if R >= 0.65 else "MEDIUM"
    else:
        verdict = "LEGITIMATE"
        threat_lvl = "LOW" if R < 0.25 else "CAUTION"

    elapsed = round(time.time() - start, 2)

    result = {
        "ssid": ssid,
        "risk_score": R,
        "threshold": TAU,
        "verdict": verdict,
        "threat_level": threat_lvl,
        "features": features,
        "weights": WEIGHTS,
        "analysis_time": elapsed,
        "timestamp": datetime.now().isoformat(),
        # Convenience top-level fields for the frontend
        "baseline_summary": {
            "trained_metrics": sum(
                1 for c in f7_data.values()
                if isinstance(c, dict) and c.get("baseline", {}).get("trained", False)
            ),
            "total_metrics": len(f7_data),
            "rssi_samples": baselines[ssid].rssi_signal.n,
        },
        "multi_ap_summary": {
            "ap_count": f8_data.get("ap_count", 1),
            "status": f8_data.get("status", "no_data"),
        },
    }

    analysis_cache[ssid] = result
    return result

# ─── Flask Routes ──────────────────────────────────────────────────────────────


@app.route("/scan")
def scan():
    return jsonify(get_wifi_networks())


@app.route("/status")
def status():
    return jsonify(get_connected_wifi())


@app.route("/profiles")
def profiles():
    return jsonify(get_saved_profiles())


@app.route("/analyze/<path:ssid>")
def analyze(ssid):
    gateway = request.args.get("gateway", None)
    result = compute_risk_score(ssid, gateway_ip=gateway)
    return jsonify(result)


@app.route("/analyze-connected")
def analyze_connected():
    info = get_connected_wifi()
    if not info["ssid"]:
        return jsonify({"error": "Not connected to any network"}), 400
    result = compute_risk_score(info["ssid"])
    return jsonify(result)


@app.route("/baseline/<path:ssid>")
def get_baseline(ssid):
    """
    Returns the learned baseline profile for a given SSID.
    Useful for debugging and UI display.
    """
    profile = baselines.get(ssid)
    if not profile:
        return jsonify({"error": "No baseline data for this SSID"}), 404

    return jsonify({
        "ssid": ssid,
        "metrics": {
            "rssi_signal": profile.rssi_signal.to_dict(),
            "dhcp_rtt": profile.dhcp_rtt.to_dict(),
            "dns_anomaly": profile.dns_anomaly.to_dict(),
            "os_ttl": profile.os_ttl.to_dict(),
        },
        "known_bssids": list(profile.known_bssids),
    })


@app.route("/baseline/<path:ssid>", methods=["DELETE"])
def reset_baseline(ssid):
    """Reset the learned baseline for a specific SSID."""
    if ssid in baselines:
        del baselines[ssid]
    return jsonify({"status": "reset", "ssid": ssid})


@app.route("/multi-ap/<path:ssid>")
def get_multi_ap(ssid):
    """
    Returns per-BSSID behavioral snapshots and divergence analysis for a given SSID.
    """
    score, detail = correlator.compute_divergence(ssid)
    return jsonify({
        "ssid": ssid,
        "divergence_score": score,
        "detail": detail,
    })


@app.route("/multi-ap")
def get_all_multi_ap():
    """Returns a summary of all SSIDs tracked by the multi-AP correlator."""
    result = []
    for ssid in correlator.get_all_ssids():
        score, detail = correlator.compute_divergence(ssid)
        result.append({
            "ssid": ssid,
            "ap_count": detail.get("ap_count", 0),
            "divergence_score": score,
            "status": detail.get("status", "no_data"),
        })
    return jsonify(result)


@app.route("/connect", methods=["POST"])
def connect():
    data = request.json
    ssid = data.get("ssid", "")
    password = data.get("password", "")

    if password:
        profile = f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <n>{ssid}</n>
    <SSIDConfig><SSID><n>{ssid}</n></SSID></SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM><security>
        <authEncryption>
            <authentication>WPA2PSK</authentication>
            <encryption>AES</encryption>
            <useOneX>false</useOneX>
        </authEncryption>
        <sharedKey>
            <keyType>passPhrase</keyType>
            <protected>false</protected>
            <keyMaterial>{password}</keyMaterial>
        </sharedKey>
    </security></MSM>
</WLANProfile>"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".xml", delete=False, encoding="utf-8") as f:
            f.write(profile)
            path = f.name
        try:
            run_cmd(f'netsh wlan add profile filename="{path}"')
        finally:
            os.unlink(path)

    run_cmd(f'netsh wlan connect name="{ssid}"')
    return jsonify({"status": "connecting", "ssid": ssid})


@app.route("/disconnect", methods=["POST"])
def disconnect():
    run_cmd("netsh wlan disconnect")
    return jsonify({"status": "disconnected"})


@app.route("/forget", methods=["POST"])
def forget():
    data = request.json
    ssid = data.get("ssid", "")
    run_cmd(f'netsh wlan delete profile name="{ssid}"')
    return jsonify({"status": "forgotten", "ssid": ssid})


if __name__ == "__main__":
    app.run(debug=True)
