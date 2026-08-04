"""Practical 1 - Intrusion Detection (owner: Yash)
Deploy support: a live, streaming CICFlowMeter for TCP.

CIC-IDS2017 was not captured as a spreadsheet. It was produced by pushing a raw
`.pcap` through CICFlowMeter, which groups packets into bidirectional flows and
emits ~80 statistics per flow. `prepare.py` then adds the per-minute rate
features on top. So the *only* honest way to feed the deployed Random Forest with
traffic it has never seen is to reproduce that first step: turn real packets, as
they arrive, back into the same flow statistics.

That is this file. It takes a stream of scapy TCP packets and assembles them into
flows keyed by the canonical 5-tuple, tracking each direction separately, and on
flow completion emits a dict whose keys are **exactly** the 67 raw feature names
the model expects (see `Raw Datasets/.../Tuesday-WorkingHours...csv`). The 12
engineered rate features are added by the caller (`deploy_live.py`) from a
trailing-window view, because those are a property of the *host over time*, not
of a single flow.

What is and isn't faithful to CICFlowMeter, stated plainly because an examiner
will ask:

  * **Faithful:** flow keying, forward/backward split (forward = direction of the
    first packet), packet-length and inter-arrival-time statistics per direction,
    the TCP-flag counts, header-length sums, the active/idle split on a 5 s gap,
    init-window bytes, and the microsecond time base CICFlowMeter uses.
  * **Approximated:** a handful of columns that depend on CICFlowMeter's exact
    payload-vs-segment accounting are computed from the transport payload length,
    which can differ by a few bytes. These are low-importance columns for this
    task; the detection is carried by the rate features and the coarse flow
    shape, which are robust to that.

None of this needs root: packets come from a `dumpcap` pipe (see deploy_live.py),
so the whole detector runs as a normal user.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

# CICFlowMeter works in microseconds; CIC-IDS2017 "Flow Duration" is microseconds
# (values in the 10^5-10^7 range), so we match that base or every time-derived
# raw feature lands in the wrong order of magnitude for the trained model.
US = 1_000_000

# CICFlowMeter's default idle threshold: a gap longer than this ends an "active"
# burst and starts an "idle" period.
ACTIVITY_TIMEOUT_US = 5 * US

# A flow with no packets for this long is considered finished and flushed, even
# without a clean FIN/RST. CICFlowMeter's default is 120 s.
FLOW_TIMEOUT_US = 120 * US

PROTO_TCP = 6


def _stats(xs: list[float]) -> tuple[float, float, float, float]:
    """(max, min, mean, std) of a list, all zero when empty. Population std,
    which is what CICFlowMeter reports (ddof=0)."""
    if not xs:
        return 0.0, 0.0, 0.0, 0.0
    a = np.asarray(xs, dtype=np.float64)
    return float(a.max()), float(a.min()), float(a.mean()), float(a.std())


@dataclass
class Flow:
    """One bidirectional TCP flow, accumulated packet by packet.

    Forward is fixed as the direction of the first packet seen - for a normal
    connection that is the client's SYN, so "forward" is client->server, matching
    CICFlowMeter.
    """

    src: str
    sport: int
    dst: str
    dport: int
    first_ts_us: int
    last_ts_us: int = 0

    # per-packet payload lengths, split by direction
    fwd_len: list[int] = field(default_factory=list)
    bwd_len: list[int] = field(default_factory=list)
    # per-packet header bytes (ip + tcp), split by direction
    fwd_hdr: list[int] = field(default_factory=list)
    bwd_hdr: list[int] = field(default_factory=list)
    # arrival timestamps (us) for IAT, one list per direction plus the flow as a whole
    all_ts: list[int] = field(default_factory=list)
    fwd_ts: list[int] = field(default_factory=list)
    bwd_ts: list[int] = field(default_factory=list)

    # TCP flag tallies over the whole flow
    fin = 0
    syn = 0
    rst = 0
    psh = 0
    ack = 0
    urg = 0
    ece = 0
    cwr = 0
    fwd_psh = 0
    bwd_psh = 0
    fwd_urg = 0
    bwd_urg = 0

    init_win_fwd: int = -1
    init_win_bwd: int = -1
    act_data_fwd = 0  # forward packets that actually carried payload

    # book-keeping for flow termination
    fin_seen = 0
    got_rst = False

    def add(self, ts_us: int, forward: bool, payload: int, hdr: int,
            flags: int, window: int) -> None:
        self.last_ts_us = ts_us
        self.all_ts.append(ts_us)
        if forward:
            self.fwd_len.append(payload)
            self.fwd_hdr.append(hdr)
            self.fwd_ts.append(ts_us)
            if self.init_win_fwd < 0:
                self.init_win_fwd = window
            if payload > 0:
                self.act_data_fwd += 1
        else:
            self.bwd_len.append(payload)
            self.bwd_hdr.append(hdr)
            self.bwd_ts.append(ts_us)
            if self.init_win_bwd < 0:
                self.init_win_bwd = window

        # flag decode: FIN1 SYN2 RST4 PSH8 ACK16 URG32 ECE64 CWR128
        if flags & 0x01:
            self.fin += 1
            self.fin_seen += 1
        if flags & 0x02:
            self.syn += 1
        if flags & 0x04:
            self.rst += 1
            self.got_rst = True
        if flags & 0x08:
            self.psh += 1
            if forward:
                self.fwd_psh += 1
            else:
                self.bwd_psh += 1
        if flags & 0x10:
            self.ack += 1
        if flags & 0x20:
            self.urg += 1
            if forward:
                self.fwd_urg += 1
            else:
                self.bwd_urg += 1
        if flags & 0x40:
            self.ece += 1
        if flags & 0x80:
            self.cwr += 1

    def is_complete(self, now_us: int) -> bool:
        """Finished on a reset, on FIN from both sides, or after idle timeout."""
        if self.got_rst:
            return True
        if self.fin_seen >= 2:
            return True
        return (now_us - self.last_ts_us) > FLOW_TIMEOUT_US

    # ----------------------------------------------------------------- #
    def _iats(self, ts: list[int]) -> list[float]:
        """Inter-arrival times (us) between consecutive packets in a direction."""
        return [ts[i] - ts[i - 1] for i in range(1, len(ts))]

    def _active_idle(self) -> tuple[list[float], list[float]]:
        """CICFlowMeter's active/idle split: walk the flow's packet gaps; a gap
        longer than ACTIVITY_TIMEOUT ends the current active burst and is logged
        as an idle period."""
        ts = self.all_ts
        active, idle = [], []
        if len(ts) < 2:
            return active, idle
        burst_start = ts[0]
        prev = ts[0]
        for t in ts[1:]:
            if (t - prev) > ACTIVITY_TIMEOUT_US:
                active.append(prev - burst_start)
                idle.append(t - prev)
                burst_start = t
            prev = t
        active.append(prev - burst_start)
        return active, idle

    def features(self) -> dict[str, float]:
        """Emit the 67 raw CIC-IDS2017 flow columns for this flow, by exact name."""
        dur = max(self.last_ts_us - self.first_ts_us, 0)
        dur_s = dur / US if dur else 0.0

        n_fwd, n_bwd = len(self.fwd_len), len(self.bwd_len)
        n_all = n_fwd + n_bwd
        tot_fwd_bytes = float(sum(self.fwd_len))
        tot_bwd_bytes = float(sum(self.bwd_len))
        all_len = self.fwd_len + self.bwd_len

        f_max, f_min, f_mean, f_std = _stats(self.fwd_len)
        b_max, b_min, b_mean, b_std = _stats(self.bwd_len)
        p_max, p_min, p_mean, p_std = _stats(all_len)

        flow_iat = self._iats(sorted(self.all_ts))
        fwd_iat = self._iats(self.fwd_ts)
        bwd_iat = self._iats(self.bwd_ts)
        fi_max, fi_min, fi_mean, fi_std = _stats(flow_iat)
        ff_max, ff_min, ff_mean, ff_std = _stats(fwd_iat)
        bf_max, bf_min, bf_mean, bf_std = _stats(bwd_iat)

        active, idle = self._active_idle()
        a_max, a_min, a_mean, a_std = _stats(active)
        i_max, i_min, i_mean, i_std = _stats(idle)

        f = {
            "Protocol": float(PROTO_TCP),
            "Flow Duration": float(dur),
            "Total Fwd Packets": float(n_fwd),
            "Total Backward Packets": float(n_bwd),
            "Total Length of Fwd Packets": tot_fwd_bytes,
            "Total Length of Bwd Packets": tot_bwd_bytes,
            "Fwd Packet Length Max": f_max,
            "Fwd Packet Length Min": f_min,
            "Fwd Packet Length Mean": f_mean,
            "Fwd Packet Length Std": f_std,
            "Bwd Packet Length Max": b_max,
            "Bwd Packet Length Min": b_min,
            "Bwd Packet Length Mean": b_mean,
            "Bwd Packet Length Std": b_std,
            "Flow Bytes/s": (tot_fwd_bytes + tot_bwd_bytes) / dur_s if dur_s else 0.0,
            "Flow Packets/s": n_all / dur_s if dur_s else 0.0,
            "Flow IAT Mean": fi_mean,
            "Flow IAT Std": fi_std,
            "Flow IAT Max": fi_max,
            "Flow IAT Min": fi_min,
            "Fwd IAT Total": float(sum(fwd_iat)),
            "Fwd IAT Mean": ff_mean,
            "Fwd IAT Std": ff_std,
            "Fwd IAT Max": ff_max,
            "Fwd IAT Min": ff_min,
            "Bwd IAT Total": float(sum(bwd_iat)),
            "Bwd IAT Mean": bf_mean,
            "Bwd IAT Std": bf_std,
            "Bwd IAT Max": bf_max,
            "Bwd IAT Min": bf_min,
            "Fwd PSH Flags": float(self.fwd_psh),
            "Fwd Header Length": float(sum(self.fwd_hdr)),
            "Bwd Header Length": float(sum(self.bwd_hdr)),
            "Fwd Packets/s": n_fwd / dur_s if dur_s else 0.0,
            "Bwd Packets/s": n_bwd / dur_s if dur_s else 0.0,
            "Min Packet Length": p_min,
            "Max Packet Length": p_max,
            "Packet Length Mean": p_mean,
            "Packet Length Std": p_std,
            "Packet Length Variance": p_std * p_std,
            "FIN Flag Count": float(self.fin),
            "SYN Flag Count": float(self.syn),
            "RST Flag Count": float(self.rst),
            "PSH Flag Count": float(self.psh),
            "ACK Flag Count": float(self.ack),
            "URG Flag Count": float(self.urg),
            "ECE Flag Count": float(self.ece),
            "Down/Up Ratio": float(n_bwd / n_fwd) if n_fwd else 0.0,
            "Average Packet Size": (tot_fwd_bytes + tot_bwd_bytes) / n_all if n_all else 0.0,
            "Avg Fwd Segment Size": f_mean,
            "Avg Bwd Segment Size": b_mean,
            # CICFlowMeter emits this duplicate column; the trained model has a
            # weight slot for it, so we mirror it rather than leave it zero.
            "Fwd Header Length.1": float(sum(self.fwd_hdr)),
            # Single-subflow flows: subflow totals equal flow totals.
            "Subflow Fwd Packets": float(n_fwd),
            "Subflow Fwd Bytes": tot_fwd_bytes,
            "Subflow Bwd Packets": float(n_bwd),
            "Subflow Bwd Bytes": tot_bwd_bytes,
            "Init_Win_bytes_forward": float(max(self.init_win_fwd, 0)),
            "Init_Win_bytes_backward": float(max(self.init_win_bwd, 0)),
            "act_data_pkt_fwd": float(self.act_data_fwd),
            "min_seg_size_forward": float(min(self.fwd_hdr)) if self.fwd_hdr else 0.0,
            "Active Mean": a_mean,
            "Active Std": a_std,
            "Active Max": a_max,
            "Active Min": a_min,
            "Idle Mean": i_mean,
            "Idle Std": i_std,
            "Idle Max": i_max,
            "Idle Min": i_min,
        }
        return f


class FlowMeter:
    """Assembles a packet stream into flows and yields them as they complete.

    Usage:
        fm = FlowMeter()
        for pkt in packets:
            for flow in fm.push(ts_us, src, sport, dst, dport, payload, hdr, flags, win):
                ...   # flow is done, score it
        for flow in fm.flush_all(now_us):   # end of capture / periodic sweep
            ...
    """

    def __init__(self) -> None:
        self.flows: dict[tuple, Flow] = {}

    @staticmethod
    def _key(src, sport, dst, dport) -> tuple:
        """Canonical, direction-independent 5-tuple so both halves of a
        conversation map to one flow. The endpoint with the lower (ip, port)
        sorts first; direction is decided per packet against the flow's origin."""
        a, b = (src, sport), (dst, dport)
        return (a, b) if a <= b else (b, a)

    def push(self, ts_us, src, sport, dst, dport, payload, hdr, flags, window):
        key = self._key(src, sport, dst, dport)
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(src=src, sport=sport, dst=dst, dport=dport,
                        first_ts_us=ts_us, last_ts_us=ts_us)
            self.flows[key] = flow
        forward = (src, sport) == (flow.src, flow.sport)
        flow.add(ts_us, forward, payload, hdr, flags, window)

        if flow.is_complete(ts_us):
            del self.flows[key]
            yield flow

    def flush_idle(self, now_us: int):
        """Emit flows that have gone quiet past the timeout - called periodically
        so long-lived-but-idle flows don't sit in memory forever."""
        done = [k for k, fl in self.flows.items() if fl.is_complete(now_us)]
        for k in done:
            fl = self.flows.pop(k)
            yield fl

    def flush_all(self, now_us: int):
        """End of stream: emit every flow still open, complete or not."""
        for k in list(self.flows):
            yield self.flows.pop(k)
