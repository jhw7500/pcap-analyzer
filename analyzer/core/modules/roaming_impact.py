"""9. 로밍 전후 영향 분석 — canonical 로밍의 retry/RSSI/ping 변화를 측정."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from typing import Any, Dict, List
from ..models import Frame, AnalysisSection, count_retries, retry_rate, retry_rate_text
from ..detector import mac_name
from ..ping_matching import (
    DEFAULT_REPLY_TIMEOUT_SEC,
    LATE_STATUS,
    LOSS_STATUSES,
    OBSERVED_STATUS,
    PAIRED_STATUSES,
    UNSEEN_STATUS,
    build_ping_matches,
    entry_flow,
    flow_stations,
)
from ..thresholds import is_retry_burst
from .roaming import pair_roaming_sequences

WINDOW_SEC = 3


def _find_roaming_events(frames: List[Frame], roles: Dict) -> List[Dict]:
    """4번 로밍 섹션과 같은 pairing으로 영향 분석 이벤트를 만든다.

    예전 구현은 마지막 Auth를 소비하지 않고 모든 Assoc/Reassoc과 조합해 retry·
    association 재시도를 별도 로밍으로 중복 계수했다(TEST14: canonical 884 대비
    914). 탐지 규칙을 다시 만들지 않고 canonical pairing을 그대로 직렬화한다.
    """
    sta_macs = {m for m, r in roles.items() if r.get("role") == "STA"}
    roaming_frames = [frame for frame in frames if frame.is_roaming_related]
    events = []
    for pairing in pair_roaming_sequences(roaming_frames, sta_macs):
        auth = pairing.auth
        assoc = pairing.assoc
        events.append({
            "sta": assoc.ta,
            "ap": assoc.ra,
            "auth_frame": auth,
            "assoc_frame": assoc,
            "epoch": (auth or assoc).epoch,
            "handshake_ms": pairing.gap_ms,
        })
    return events


def _calc_stats(flist):
    if not flist:
        return {"total": 0, "retry": 0, "retry_base": 0, "retry_pct": 0.0, "rssi_avg": None}
    retries, retry_base = count_retries(flist)
    rssis = [f.rssi_first for f in flist if f.rssi_first is not None]
    return {
        "total": len(flist),
        "retry": retries,
        "retry_base": retry_base,
        "retry_pct": retry_rate(retries, retry_base),
        "rssi_avg": sum(rssis) / len(rssis) if rssis else None,
    }


def _pings_by_station(
    frames: List[Frame], roles: Dict, reply_timeout_sec: float,
) -> Dict[str, List[Dict[str, Any]]]:
    """STA별 ping 판정 목록(시간순). 짝짓기 규칙은 ping 섹션과 같은 것을 쓴다.

    예전에는 여기서 (src, dst)만으로 따로 짝지어, 잃은 요청 다음에 온 요청이 앞의
    손실을 덮어써 연속 손실이 "손실 없음"으로 나왔다.
    """
    stations = flow_stations(frames, roles)
    ping = build_ping_matches(frames, roles, reply_timeout_sec=reply_timeout_sec)
    by_station: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    entries = ping["full_list"] + ping["observations"] + ping["unseen"]
    for entry in sorted(entries, key=lambda e: e["epoch"]):
        for sta in stations.get(entry_flow(entry), ()):
            by_station[sta].append(entry)
    return by_station


def _ping_text(entries: List[Dict[str, Any]]) -> tuple[str, bool]:
    """로밍 전후 ping 한 줄과, 문제로 볼지 여부."""
    status = Counter(e["status"] for e in entries)
    lost = sum(status[s] for s in LOSS_STATUSES)
    answered = sum(status[s] for s in PAIRED_STATUSES)
    late = status[LATE_STATUS]
    gap = f", 잡히지 않은 번호 {status[UNSEEN_STATUS]:,}건" if status[UNSEEN_STATUS] else ""
    if not lost and not answered:
        if status[OBSERVED_STATUS] or gap:
            return f"측정 불가 (요청이나 응답 한쪽만 잡힘{gap})", False
        return "측정 불가 (이 구간에 ping 없음)", False
    late_text = f" (지연 응답 {late}건)" if late else ""
    loss_text = f"LOSS {lost}건 ★" if lost else "손실 없음"
    # 응답까지 잡힌 ping과 한쪽만 잡힌 ping이 섞이면 "손실 없음"은 앞의 것에만 맞는 말이다.
    gap_text = f" / 다른 ping은 측정 불가 (요청이나 응답 한쪽만 잡힘{gap})" if gap else ""
    return f"성공 {answered}{late_text}, {loss_text}{gap_text}", bool(lost or late)


def analyze(frames: List[Frame], roles: Dict, index=None) -> AnalysisSection:
    lines = []
    events = _find_roaming_events(frames, roles)

    if not events:
        return AnalysisSection(
            title="9. 로밍 영향 분석", lines=["로밍 이벤트 없음"], summary="로밍 없음")

    lines.append(f"총 {len(events)}건의 로밍 이벤트 (전후 {WINDOW_SEC}초 분석)")
    lines.append("")

    reply_timeout_sec = DEFAULT_REPLY_TIMEOUT_SEC
    if index is not None:
        reply_timeout_sec = index.analysis_context.get(
            "ping_timeout_sec", DEFAULT_REPLY_TIMEOUT_SEC
        )
    pings = _pings_by_station(frames, roles, reply_timeout_sec)
    ping_epochs = {sta: [e["epoch"] for e in entries] for sta, entries in pings.items()}

    problem_count = 0
    for i, ev in enumerate(events):
        sta = mac_name(ev["sta"], roles)
        ap = mac_name(ev["ap"], roles)

        # index 활용: O(log N) 윈도우 조회
        if index:
            before_f, after_f = index.sta_frames_in_window(
                ev["sta"], ev["epoch"], WINDOW_SEC, WINDOW_SEC)
        else:
            before_f = [f for f in frames
                        if ev["epoch"] - WINDOW_SEC <= f.epoch < ev["epoch"]
                        and (f.ta == ev["sta"] or f.ra == ev["sta"])]
            after_f = [f for f in frames
                       if ev["epoch"] < f.epoch <= ev["epoch"] + WINDOW_SEC
                       and (f.ta == ev["sta"] or f.ra == ev["sta"])]

        b = _calc_stats(before_f)
        a = _calc_stats(after_f)

        # ping 체크 (전후 윈도우 안에 보낸 것만)
        epochs = ping_epochs.get(ev["sta"], [])
        ping_text, ping_problem = _ping_text(pings.get(ev["sta"], [])[
            bisect_left(epochs, ev["epoch"] - WINDOW_SEC):
            bisect_right(epochs, ev["epoch"] + WINDOW_SEC)])

        has_problem = is_retry_burst(a["retry"], a["retry_base"]) or ping_problem
        if has_problem:
            problem_count += 1

        marker = "★" if has_problem else " "
        start_frame = ev["auth_frame"]
        start_time = (start_frame or ev["assoc_frame"]).time_short
        lines.append(f"[로밍 #{i+1}] {marker} {sta}: →{ap}  {start_time}")
        if start_frame is None:
            lines.append(
                f"  ├─ 핸드셰이크: 측정불가 "
                f"(Auth 미포착→#{ev['assoc_frame'].number})"
            )
        else:
            lines.append(
                f"  ├─ 핸드셰이크: {ev['handshake_ms']:.0f}ms "
                f"(#{start_frame.number}→#{ev['assoc_frame'].number})"
            )

        if b["total"] > 0:
            rssi_b = f", RSSI {b['rssi_avg']:.0f}dBm" if b["rssi_avg"] else ""
            lines.append(f"  ├─ 전 {WINDOW_SEC}초: retry {retry_rate_text(b['retry'], b['retry_base'], 0)} "
                         f"({b['retry']}/{b['retry_base']}){rssi_b}")
        else:
            lines.append(f"  ├─ 전 {WINDOW_SEC}초: 프레임 없음")

        if a["total"] > 0:
            rssi_a = f", RSSI {a['rssi_avg']:.0f}dBm" if a["rssi_avg"] else ""
            lines.append(f"  ├─ 후 {WINDOW_SEC}초: retry {retry_rate_text(a['retry'], a['retry_base'], 0)} "
                         f"({a['retry']}/{a['retry_base']}){rssi_a}")
        else:
            lines.append(f"  ├─ 후 {WINDOW_SEC}초: 프레임 없음")

        lines.append(f"  └─ Ping: {ping_text}")
        lines.append("")

    summary = f"로밍 {len(events)}건, 문제 {problem_count}건"
    return AnalysisSection(title="9. 로밍 영향 분석", lines=lines, summary=summary)
