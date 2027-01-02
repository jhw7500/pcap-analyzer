"""10. Ping Loss 구간 탐지 — 응답 없는 Request + 원인 역추적"""

from typing import Any, Dict, List
from ..models import Frame, AnalysisSection, count_retries, retry_rate
from ..indexer import roaming_concerns
from ..ping_matching import (
    build_ping_matches,
    find_time_streaks,
    flow_stations,
    split_echoes,
)
from ..thresholds import RETRY_DANGER_PCT, RSSI_DANGER_DBM, is_retry_burst


def _unanswered_note(stats: Dict[str, Any]) -> str:
    """응답을 한 번도 못 본 흐름이 있으면 그 사실을 적는다. 없으면 빈 문자열."""
    requests = stats["unanswered_requests"]
    if not requests:
        return ""
    return (
        f"응답이 한 번도 잡히지 않은 흐름의 요청 {requests:,}건은 뺐다 — "
        "상대가 응답하지 않았는지 캡처가 놓쳤는지 가릴 수 없다"
    )


def _no_loss_section(stats: Dict[str, Any]) -> AnalysisSection:
    """응답 없는 요청이 없을 때. 잰 결과인지, 잴 수 없었던 것인지를 구분한다."""
    requests, replies = stats["req_total_raw"], stats["reply_total_raw"]
    note = _unanswered_note(stats)
    if stats["loss_base"]:
        if note:
            lines = ["응답이 잡힌 흐름에서는 응답 없는 ping 없음", note]
        else:
            lines = ["응답 없는 ping 없음 — 모든 Request에 Reply 수신"]
        summary = "ping loss 없음" + (" (일부 측정 불가)" if note else "")
    elif requests or replies:
        lines = [f"손실 측정 불가 — 요청이나 응답 한쪽만 잡힘 "
                 f"(요청 {requests:,}건, 응답 {replies:,}건)"]
        if stats["seq_gap_losses"]:
            lines.append(f"중간에 잡히지 않은 번호 {stats['seq_gap_losses']:,}건 — "
                         "잃은 것인지 캡처가 놓친 것인지 가릴 수 없다")
        summary = "ping loss 측정 불가"
    else:
        lines = ["손실 측정 불가 — ICMP ping 프레임 없음"]
        summary = "ping 없음"
    return AnalysisSection(title="10. Ping Loss 분석", lines=lines, summary=summary)


def _find_losses(frames: List[Frame], ping: Dict[str, Any]) -> List[Frame]:
    # 한 프레임에 ping이 여럿, 번호가 같은 다른 흐름까지 묶일 수 있어 흐름도 키에 넣는다.
    requests = {
        (f.number, f.ip_src, f.ip_dst, f.icmp_ident, f.icmp_seq): f
        for f in split_echoes(frames) if f.is_icmp_request
    }
    losses: List[Frame] = []
    for item in ping.get("losses", []):
        req = requests.get(tuple(
            item.get(k) for k in ("req_num", "src", "dst", "ident", "seq")
        ))
        if req is not None:
            losses.append(req)
    return losses


def _diagnose_loss(
    loss_frame: Frame,
    roles: Dict[str, Dict[str, Any]],
    index=None,
    frames=None,
    window: float = 1.0,
    stations=None,
) -> Dict[str, Any]:
    """stations: 이 ping을 나른 STA의 MAC. 주면 그 STA의 로밍·재전송·신호만 원인으로 본다."""
    t = loss_frame.epoch

    if index:
        before_f, after_f = index.frames_in_window(t, window, window)
        nearby = before_f + after_f
        roaming_nearby = index.nearest_roaming(
            t, max_gap=5.0, stations=stations, bssid=loss_frame.bssid
        )
    else:
        source_frames = frames or []
        nearby = [f for f in source_frames if t - window <= f.epoch <= t + window]
        roaming_nearby = None
        for f in source_frames:
            if (f.is_roaming_related and f.subtype in ("11", "0", "2")
                    and roaming_concerns(f, stations, loss_frame.bssid)):
                gap = abs(f.epoch - t)
                if gap < 5:
                    if roaming_nearby is None or gap < abs(roaming_nearby.epoch - t):
                        roaming_nearby = f

    if stations is not None:
        nearby = [f for f in nearby if f.ta in stations or f.ra in stations]
    retry_count, retry_base = count_retries(nearby)
    retry_pct = retry_rate(retry_count, retry_base)

    rssis = [f.rssi_first for f in nearby if f.rssi_first is not None]
    rssi_avg = sum(rssis) / len(rssis) if rssis else None

    cause = "불명"
    if roaming_nearby and abs(roaming_nearby.epoch - t) < 2:
        cause = f"로밍 중 (#{roaming_nearby.number} {roaming_nearby.subtype_name})"
    # 손실 시점 ±1s의 재전송 폭주 — 지속 retry율보다 높은 경계를 쓴다.
    elif is_retry_burst(retry_count, retry_base):
        cause = f"Retry 폭증 ({retry_pct:.0f}%)"
    elif rssi_avg is not None and rssi_avg < RSSI_DANGER_DBM:
        cause = f"RSSI 약화 ({rssi_avg:.0f}dBm)"
    elif is_retry_burst(retry_count, retry_base, RETRY_DANGER_PCT):
        cause = f"Retry 증가 ({retry_pct:.0f}%)"

    return {
        "retry_pct": retry_pct,
        "retry_base": retry_base,
        "rssi_avg": rssi_avg,
        "roaming_nearby": roaming_nearby,
        "cause": cause,
        "nearby_total": len(nearby),
    }


def analyze(
    frames: List[Frame], roles: Dict[str, Dict[str, Any]], index=None
) -> AnalysisSection:
    lines = []

    ping = build_ping_matches(frames, roles)
    losses = _find_losses(frames, ping)
    if not losses:
        return _no_loss_section(ping["stats"])

    # 방어적 정렬 — 아래 전역/장치별 streak 탐지가 시간순을 전제한다. 현재 _find_losses는
    # epoch 정렬된 리스트를 주지만(build_ping_matches에서 정렬), 상류 변경에도 안전하도록 고정.
    losses.sort(key=lambda f: f.epoch)

    lines.append(f"응답 없는 ICMP Request: {len(losses)}건")
    note = _unanswered_note(ping["stats"])
    if note:
        lines.append(note)
    lines.append("")
    lines.append(
        f"{'#':>3} | {'Frame':>6} | {'Timestamp':>15} | {'Src→Dst':>30} | "
        f"{'원인':>20} | {'Retry%':>7} | {'RSSI':>5}"
    )
    lines.append("-" * 100)

    cause_counts = {}
    stations = flow_stations(frames, roles)
    for i, req in enumerate(losses):
        diag = _diagnose_loss(
            req, roles, index=index, frames=frames,
            stations=stations.get((req.ip_src, req.ip_dst, req.icmp_ident)) or None,
        )
        cause_key = diag["cause"].split("(")[0].strip()
        cause_counts[cause_key] = cause_counts.get(cause_key, 0) + 1

        rssi_str = f"{diag['rssi_avg']:.0f}" if diag["rssi_avg"] is not None else "-"
        retry_str = f"{diag['retry_pct']:.0f}%" if diag["retry_base"] else "-"
        lines.append(
            f"{i + 1:>3} | #{req.number:>5} | {req.time_short:>15} | "
            f"{req.ip_src:>14}→{req.ip_dst:<14} | "
            f"{diag['cause']:>20} | {retry_str:>6} | {rssi_str:>5}"
        )

    # 연속 loss 구간 (전역 — 시간 기준, 장치 혼합). losses는 epoch 오름차순.
    lines.append("")
    lines.append("연속 Loss 구간 (전역):")
    if len(losses) >= 2:
        streaks = find_time_streaks([f.epoch for f in losses])
        if streaks:
            for s, e in streaks:
                dur = losses[e].epoch - losses[s].epoch
                lines.append(
                    f"  {losses[s].time_short} ~ {losses[e].time_short} "
                    f"({e - s + 1}건, {dur:.1f}초) "
                    f"근거: #{losses[s].number}~#{losses[e].number}"
                )
        else:
            lines.append("  연속 loss 구간 없음 (산발적 발생)")
    else:
        lines.append("  단발성 loss 1건")

    # 장치별 연속 loss 구간 — 특정 장치(src→dst 흐름)가 연속 실패한 구간을 분리 표시.
    # 전역 구간은 서로 다른 장치의 loss가 시간상 가까우면 한 구간으로 섞이므로, 흐름별로
    # 따로 묶어 "어느 장치가 언제부터 연속 실패했는지"를 명확히 한다.
    lines.append("")
    lines.append("장치별 연속 Loss 구간:")
    by_flow: Dict[str, List[Frame]] = {}
    for f in losses:
        by_flow.setdefault(f"{f.ip_src}→{f.ip_dst}", []).append(f)
    dev_streak_found = False
    for flow in sorted(by_flow):
        fl = sorted(by_flow[flow], key=lambda x: x.epoch)
        for s, e in find_time_streaks([x.epoch for x in fl]):
            dev_streak_found = True
            dur = fl[e].epoch - fl[s].epoch
            lines.append(
                f"  {flow}: {fl[s].time_short} ~ {fl[e].time_short} "
                f"({e - s + 1}건, {dur:.1f}초) 근거: #{fl[s].number}~#{fl[e].number}"
            )
    if not dev_streak_found:
        lines.append("  장치별 연속 loss 구간 없음")

    lines.append("")
    lines.append("원인별 분포:")
    for cause, cnt in sorted(cause_counts.items(), key=lambda x: -x[1]):
        lines.append(f"  {cause}: {cnt}건")

    summary = f"ping loss {len(losses)}건"
    return AnalysisSection(title="10. Ping Loss 분석", lines=lines, summary=summary)
