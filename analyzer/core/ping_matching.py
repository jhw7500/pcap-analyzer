"""ICMP echo request/reply 매칭 + seq gap 기반 손실 검출.

알고리즘 (3-phase):

1. 흐름 수집: 모든 ICMP echo를 (src, dst, ident) 키의 흐름으로 그룹화.
   같은 (흐름, seq)가 window 내에 다시 나오면 802.11 retry로 dedup.

2. 양방향 매칭: request 흐름 (A,B,id)와 reply 흐름 (B,A,id)이 둘 다 존재하면
   시간순 seq 매칭으로 RTT 계산. 매칭 안 된 request는 "확정 loss"로 분류.

3. seq gap 검출: 단방향 흐름(짝꿍 흐름이 없음)은 흐름 내 seq 단조 증가의 갭만큼을
   "실제 무선구간 손실"로 카운트. 갭이 아닌 정상 송신 사이클은 measurable에는
   포함되지만 RTT는 측정 불가(unmeasurable RTT)로 표시.

loss_pct = (확정 손실 reply_missing + 단방향 seq_gap) / (matched + 그 손실 + unmeasurable) × 100

양쪽 모두 미관측(fully_unobserved) seq 갭은 request조차 캡처되지 않아 "보냈는데 응답
없음(손실)"인지 "monitor가 request를 못 잡음(캡처 누락)"인지 구분할 수 없으므로 손실에
넣지 않고 fully_unobserved로만 별도 집계한다. (같은 캡처에서 reply만 잡힌 seq=
request_missing가 다수 존재하는 것이 후자의 직접 증거 — request를 놓쳐도 ping은 정상.)
"""
from dataclasses import replace
from typing import Any, Dict, Iterable, Iterator, List, Tuple

from .models import Frame
from .detector import _is_unicast, mac_name
from .merge import _format_corrected_timestamp


PING_MATCH_WINDOW_SEC = 30.0
DEFAULT_REPLY_TIMEOUT_SEC = 1.0
# seq gap 검출 시 wrap-around나 ident 충돌로 인한 거대한 점프는 무시
_MAX_REASONABLE_GAP = 1000

# 연속 Loss 구간(streak) 판정 — 인접 loss 간격이 이 값 이하로 이어지고 길이가
# LOSS_STREAK_MIN_LEN 이상이면 하나의 "연속 실패 구간"으로 본다. 전역(ping_loss.py)·
# 장치별(structured.py) 탐지가 이 상수와 find_time_streaks를 공유해 기준을 단일화한다.
LOSS_STREAK_GAP_SEC = 2.0
LOSS_STREAK_MIN_LEN = 2


def validate_reply_timeout_sec(
    value: float, window_sec: float = PING_MATCH_WINDOW_SEC
) -> float:
    """Ping 응답 제한시간을 검증해 float로 반환한다."""
    import math

    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0 < value <= window_sec
    ):
        raise ValueError(f"Ping timeout은 0초 초과 {window_sec:g}초 이하여야 합니다.")
    return float(value)


def find_time_streaks(
    epochs: List[float],
    gap_sec: float = LOSS_STREAK_GAP_SEC,
    min_len: int = LOSS_STREAK_MIN_LEN,
) -> List[Tuple[int, int]]:
    """오름차순 정렬된 epoch 리스트에서 연속 구간의 (시작index, 끝index) 목록 반환.

    인접 원소 간격이 gap_sec 이하로 이어지는 run 중 길이가 min_len 이상인 것만
    포함한다(inclusive 인덱스). 입력은 **오름차순 정렬 전제** — 호출부가 보장한다.
    """
    streaks: List[Tuple[int, int]] = []
    n = len(epochs)
    if n == 0:
        return streaks
    start = 0
    for j in range(1, n):
        if epochs[j] - epochs[j - 1] > gap_sec:
            if j - start >= min_len:
                streaks.append((start, j - 1))
            start = j
    if n - start >= min_len:
        streaks.append((start, n - 1))
    return streaks


def build_ping_stats(
    pairs: List[Dict[str, Any]],
    losses: List[Dict[str, Any]],
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    rtt_values = [p["rtt_ms"] for p in pairs if p.get("rtt_ms") is not None]
    rtt_sorted = sorted(rtt_values) if rtt_values else []
    total = len(pairs) + len(losses)
    base: Dict[str, Any] = {
        "count": len(rtt_sorted),
        "loss_count": len(losses),
        "loss_pct": round(len(losses) * 100 / total, 1) if total else 0,
    }
    if rtt_sorted:
        base.update({
            "min": round(rtt_sorted[0], 2),
            "max": round(rtt_sorted[-1], 2),
            "avg": round(sum(rtt_sorted) / len(rtt_sorted), 2),
            "p50": round(rtt_sorted[len(rtt_sorted) // 2], 2),
            "p95": round(
                rtt_sorted[min(len(rtt_sorted) - 1, int(len(rtt_sorted) * 0.95))], 2
            ),
            "p99": round(
                rtt_sorted[min(len(rtt_sorted) - 1, int(len(rtt_sorted) * 0.99))], 2
            ),
        })
    else:
        base.update({"min": None, "max": None, "avg": None, "p50": None, "p95": None, "p99": None})
    if extra:
        base.update(extra)
    return base


def _seq_int(s: str) -> int | None:
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return None


def _detect_gaps(seqs: List[int]) -> List[int]:
    """정렬된 seq 리스트에서 누락된 seq 번호 리스트를 반환.

    인접 차이가 1보다 크지만 _MAX_REASONABLE_GAP 이하인 경우만 갭으로 인정
    (wrap-around나 ident 충돌로 인한 큰 점프 무시).
    """
    if len(seqs) < 2:
        return []
    missing: List[int] = []
    for prev, cur in zip(seqs, seqs[1:]):
        diff = cur - prev
        if 1 < diff <= _MAX_REASONABLE_GAP:
            missing.extend(range(prev + 1, cur))
    return missing


_ECHO_TYPES = ("8", "0")
_IP_PROTO_ICMP = "1"


def split_echoes(frames: Iterable[Frame]) -> Iterator[Frame]:
    """ICMP echo를 **한 건에 Frame 하나**로 낸다. ping을 세는 곳은 모두 이걸 거친다.

    A-MSDU는 한 프레임에 IP 패킷 여럿을 싣고, tshark는 그 값을 쉼표로 잇는다. 그대로
    비교하면 "A,A"와 "A"가 다른 흐름이 되고 "8,8"은 요청으로 세지 않아, 비어 보이는
    번호가 손실로 집계된다. 보통 프레임은 같은 객체를, 묶인 프레임은 echo마다 값을
    하나씩 가진 사본을 낸다(프레임 번호와 시각은 같다). echo가 아닌 프레임은 건너뛴다.
    """
    for f in frames:
        if not f.icmp_type:
            continue
        if "," in f.icmp_type or "," in f.ip_src or "," in f.ip_dst:
            yield from _split_packed_echoes(f)
        elif f.icmp_type in _ECHO_TYPES:
            yield f


def _split_packed_echoes(f: Frame) -> Iterator[Frame]:
    types = f.icmp_type.split(",")
    # ICMP 오류(3, 11 …)는 원래 ping을 안에 싣고 tshark는 그것까지 잇는다("3,8").
    # 어느 값이 실제로 오간 ping인지 가릴 수 없으므로 세지 않는다.
    if any(t not in _ECHO_TYPES for t in types):
        return
    owners = _echo_addresses(f, len(types))
    idents = f.icmp_ident.split(",") if f.icmp_ident else [""] * len(types)
    seqs = f.icmp_seq.split(",") if f.icmp_seq else [""] * len(types)
    if owners is None or len(idents) != len(types) or len(seqs) != len(types):
        return
    for (src, dst), kind, ident, seq in zip(owners, types, idents, seqs):
        yield replace(f, ip_src=src, ip_dst=dst, ip_proto=_IP_PROTO_ICMP,
                      icmp_type=kind, icmp_ident=ident, icmp_seq=seq)


def _echo_addresses(f: Frame, count: int) -> List[Tuple[str, str]] | None:
    """묶인 echo들의 (src, dst). 어느 주소의 ping인지 알 수 없으면 None."""
    pairs = list(zip(f.ip_src.split(","), f.ip_dst.split(",")))
    protos = f.ip_proto.split(",")
    if len(protos) == len(pairs):
        icmp = [pair for pair, proto in zip(pairs, protos) if proto == _IP_PROTO_ICMP]
        if len(icmp) == count:
            return icmp
    # 순서를 몰라도 주소가 한 쌍뿐이면 답은 하나다.
    return pairs[:1] * count if len(set(pairs)) == 1 else None


def _flow_key_for_request(f: Frame) -> Tuple[str, str, str]:
    return (f.ip_src, f.ip_dst, f.icmp_ident)


def _flow_key_for_reply_swapped(f: Frame) -> Tuple[str, str, str]:
    """reply의 (src,dst,ident)를 swap해서 짝꿍 request 흐름 키로 정규화."""
    return (f.ip_dst, f.ip_src, f.icmp_ident)


def flow_stations(
    frames: Iterable[Frame], roles: Dict[str, Dict[str, Any]]
) -> Dict[Tuple[str, str, str], set]:
    """ping 흐름 (요청 src, 요청 dst, ident) → 그 ping을 실어 나른 STA의 MAC 집합.

    ping 결과를 로밍과 이을 때 쓴다. STA끼리의 ping은 AP가 중계하고 둘째 구간은
    재전송으로 접히므로, 요청 프레임 하나만 보면 받는 쪽 STA가 빠진다.
    """
    stations: Dict[Tuple[str, str, str], set] = {}
    for f in split_echoes(frames):
        flow = _flow_key_for_request(f) if f.is_icmp_request else _flow_key_for_reply_swapped(f)
        stations.setdefault(flow, set()).update(
            mac for mac in (f.ta, f.ra)
            if mac != f.bssid and _is_unicast(mac)
            and roles.get(mac, {}).get("role") != "AP"
        )
    return stations


def entry_flow(entry: Dict[str, Any]) -> Tuple[str, str, str]:
    """ping 목록 항목(pairs·losses·observations)의 흐름 키 — flow_stations와 같은 방향."""
    src, dst = entry.get("src") or "", entry.get("dst") or ""
    if entry.get("status") == OBSERVED_STATUS and entry.get("direction") == "reply":
        src, dst = dst, src
    return (src, dst, entry.get("ident") or "")


#: full_list entry의 `status` 어휘 — **생성부와 파생부가 함께 쓰는 단일 정의**.
#: pairs/losses는 결과 JSON에서 빠지고 이 status로 full_list에서 파생되므로
#: (ping_pairs/ping_losses), 생성부가 리터럴을 쓰면 한쪽만 바뀌었을 때 조용히
#: 빈 목록이 된다 — 예외도 로그도 없이 ping 근거가 통째로 사라진다.
MATCHED_STATUS = "matched"
LATE_STATUS = "late"
PAIRED_STATUSES = (MATCHED_STATUS, LATE_STATUS)
LOSS_STATUS = "loss"
LOSS_GAP_STATUS = "loss_gap"
LOSS_STATUSES = (LOSS_STATUS, LOSS_GAP_STATUS)
OBSERVED_STATUS = "observed"


def _entry_from_frame(
    f: Frame,
    roles: Dict[str, Dict[str, Any]],
    status: str,
    reply: Frame | None = None,
    seq_override: str | None = None,
    epoch_override: float | None = None,
) -> Dict[str, Any]:
    src = f.ip_src or ""
    dst = f.ip_dst or ""
    rtt_ms = None
    reply_num = None
    reply_time = None
    if reply is not None:
        rtt_ms = round((reply.epoch - f.epoch) * 1000, 2)
        reply_num = reply.number
        reply_time = reply.time_short
    return {
        "seq": seq_override if seq_override is not None else f.icmp_seq,
        "status": status,
        "epoch": epoch_override if epoch_override is not None else f.epoch,
        "rtt_ms": rtt_ms,
        "req_num": f.number,
        "req_time": f.time_short,
        "reply_num": reply_num,
        "reply_time": reply_time,
        "src": src,
        "dst": dst,
        "src_mac": mac_name(f.ta, roles) if f.ta else "",
        "dst_mac": mac_name(f.ra, roles) if f.ra else "",
        "has_retry": f.retry or (reply.retry if reply is not None else False),
        "req_rssi": f.rssi_first,
        "ident": f.icmp_ident,
    }


def build_ping_matches(
    frames: List[Frame],
    roles: Dict[str, Dict[str, Any]],
    window_sec: float = PING_MATCH_WINDOW_SEC,
    reply_timeout_sec: float = DEFAULT_REPLY_TIMEOUT_SEC,
) -> Dict[str, Any]:
    reply_timeout_sec = validate_reply_timeout_sec(reply_timeout_sec, window_sec)
    # === Phase 1: 흐름별 수집 + retry dedup ===
    request_flows: Dict[Tuple[str, str, str], List[Frame]] = {}
    reply_flows: Dict[Tuple[str, str, str], List[Frame]] = {}

    req_total_raw = 0
    req_retry_bit = 0
    req_retry_skipped = 0
    reply_total_raw = 0
    reply_retry_bit = 0
    reply_unique_keys: set = set()

    # 같은 (흐름, seq)가 window 내 재등장하면 retry로 dedup
    seen_req: Dict[Tuple[Tuple[str, str, str], str], float] = {}
    seen_reply: Dict[Tuple[Tuple[str, str, str], str], float] = {}

    for f in split_echoes(frames):
        if f.is_icmp_request:
            req_total_raw += 1
            if f.retry:
                req_retry_bit += 1
            flow = _flow_key_for_request(f)
            seq_key = (flow, f.icmp_seq)
            last = seen_req.get(seq_key)
            if last is not None and (f.epoch - last) < window_sec:
                req_retry_skipped += 1
                continue
            seen_req[seq_key] = f.epoch
            request_flows.setdefault(flow, []).append(f)
        elif f.is_icmp_reply:
            reply_total_raw += 1
            if f.retry:
                reply_retry_bit += 1
            flow_swapped = _flow_key_for_reply_swapped(f)
            reply_unique_keys.add((flow_swapped, f.icmp_seq))
            seq_key = (flow_swapped, f.icmp_seq)
            last = seen_reply.get(seq_key)
            if last is not None and (f.epoch - last) < window_sec:
                continue
            seen_reply[seq_key] = f.epoch
            reply_flows.setdefault(flow_swapped, []).append(f)

    # === Phase 2: 양방향 매칭 ===
    full_list: List[Dict[str, Any]] = []
    pairs: List[Dict[str, Any]] = []
    losses: List[Dict[str, Any]] = []

    bidirectional_flows: set = set()
    matched_req_ids: set = set()
    matched_reply_ids: set = set()

    for flow_key, reqs in request_flows.items():
        replies = reply_flows.get(flow_key)
        if not replies:
            continue
        bidirectional_flows.add(flow_key)
        # 시간순으로 같은 seq를 윈도우 내에서 매칭
        reply_by_seq: Dict[str, List[Frame]] = {}
        for r in replies:
            reply_by_seq.setdefault(r.icmp_seq, []).append(r)
        for req in reqs:
            candidates = reply_by_seq.get(req.icmp_seq)
            if not candidates:
                continue
            match = None
            for cand in candidates:
                if id(cand) in matched_reply_ids:
                    continue
                dt = cand.epoch - req.epoch
                if 0 <= dt <= window_sec:
                    match = cand
                    break
            if match is not None:
                matched_req_ids.add(id(req))
                matched_reply_ids.add(id(match))
                status = (
                    MATCHED_STATUS
                    if match.epoch - req.epoch <= reply_timeout_sec
                    else LATE_STATUS
                )
                entry = _entry_from_frame(req, roles, status, reply=match)
                full_list.append(entry)
                pairs.append(entry)

    # === Phase 3: 흐름별 seq 교차 검증 ===
    # 양방향 흐름은 req/reply seq 집합의 교집합·차집합으로 분류:
    #   verified_cycle   = req_seqs ∩ reply_seqs   → 양쪽 다 관측, 무선 손실 0
    #   reply_missing    = req_seqs − reply_seqs   → req만 관측, **확정 무선 손실 후보**
    #   request_missing  = reply_seqs − req_seqs   → reply만 관측, **캡처 누락** (무선 OK)
    #   fully_unobserved = seq range gap           → 양쪽 모두 미관측, 손실서 제외(캡처 한계)
    # 단방향 흐름은 seq gap만 loss로 잡고 나머지는 unmeasurable.

    seq_gap_losses = 0
    unmeasurable_count = 0
    verified_cycle_count = 0
    reply_missing_count = 0
    request_missing_count = 0
    fully_unobserved_count = 0
    flow_diag: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []

    for flow_key, reqs in request_flows.items():
        is_bidirectional = flow_key in bidirectional_flows
        req_seq_set = {r.icmp_seq for r in reqs if r.icmp_seq}
        req_seqs_int = sorted({_seq_int(s) for s in req_seq_set} - {None})

        if is_bidirectional:
            replies = reply_flows[flow_key]
            reply_seq_set = {r.icmp_seq for r in replies if r.icmp_seq}

            verified_set = req_seq_set & reply_seq_set
            reply_missing_set = req_seq_set - reply_seq_set
            request_missing_set = reply_seq_set - req_seq_set

            verified_cycle_count += len(verified_set)
            reply_missing_count += len(reply_missing_set)
            request_missing_count += len(request_missing_set)

            # 확정 무선 손실 후보: req는 보였는데 같은 seq의 reply가 캡처 어디에도 없음
            for req in reqs:
                if req.icmp_seq in reply_missing_set and id(req) not in matched_req_ids:
                    entry = _entry_from_frame(req, roles, LOSS_STATUS)
                    full_list.append(entry)
                    losses.append(entry)

            # 캡처 누락 (request_missing): reply만 보이는 케이스
            for rep in replies:
                if rep.icmp_seq in request_missing_set:
                    observations.append(_observation_entry(rep, roles, "reply"))

            # 양쪽 모두 미관측 seq 갭 — request도 reply도 캡처되지 않은 seq.
            # request를 못 본 이상 "응답 없음(손실)"으로 단정할 수 없다(monitor가
            # request를 대량 누락하는 캡처에선 정상 송수신된 ping도 안 잡힌다 —
            # 같은 캡처의 request_missing가 그 증거). 손실에 넣지 않고 별도 집계만.
            union_seqs_int = sorted(({_seq_int(s) for s in (req_seq_set | reply_seq_set)} - {None}))
            missing_seqs = _detect_gaps(union_seqs_int)
            fully_unobserved_count += len(missing_seqs)

            flow_diag.append({
                "flow": list(flow_key),
                "direction": "bidirectional",
                "verified_cycle": len(verified_set),
                "reply_missing": len(reply_missing_set),
                "request_missing": len(request_missing_set),
                "fully_unobserved": len(missing_seqs),
                "seq_min": union_seqs_int[0] if union_seqs_int else None,
                "seq_max": union_seqs_int[-1] if union_seqs_int else None,
                "matched_rtt": len([r for r in reqs if id(r) in matched_req_ids]),
            })
        else:
            # request-only 단방향: seq gap만 loss, 나머지는 unmeasurable
            unmatched = [r for r in reqs if id(r) not in matched_req_ids]
            missing_seqs = _detect_gaps(req_seqs_int)
            for ms in missing_seqs:
                _record_phantom_loss(losses, full_list, reqs, ms, "request")
            seq_gap_losses += len(missing_seqs)
            unmeasurable_count += len(unmatched)
            for req in unmatched:
                observations.append(_observation_entry(req, roles, "request"))

            flow_diag.append({
                "flow": list(flow_key),
                "direction": "request-only",
                "unique_seqs": len(req_seqs_int),
                "seq_min": req_seqs_int[0] if req_seqs_int else None,
                "seq_max": req_seqs_int[-1] if req_seqs_int else None,
                "seq_gap_losses": len(missing_seqs),
            })

    # reply-only 단방향: request 흐름이 없는 reply 흐름
    for flow_key, replies in reply_flows.items():
        if flow_key in request_flows:
            continue
        reply_seqs_int = sorted({n for r in replies for n in [_seq_int(r.icmp_seq)] if n is not None})
        missing_seqs = _detect_gaps(reply_seqs_int)
        for ms in missing_seqs:
            _record_phantom_loss(losses, full_list, replies, ms, "reply")
        seq_gap_losses += len(missing_seqs)
        unmeasurable_count += len(replies)
        for rep in replies:
            observations.append(_observation_entry(rep, roles, "reply"))
        flow_diag.append({
            "flow": list(flow_key),
            "direction": "reply-only",
            "unique_seqs": len(reply_seqs_int),
            "seq_min": reply_seqs_int[0] if reply_seqs_int else None,
            "seq_max": reply_seqs_int[-1] if reply_seqs_int else None,
            "seq_gap_losses": len(missing_seqs),
        })

    full_list.sort(key=lambda x: x["epoch"])
    pairs.sort(key=lambda x: x["epoch"])
    losses.sort(key=lambda x: x["epoch"])
    observations.sort(key=lambda x: x["epoch"])

    # 캡처 모드 판정 (아래 헬퍼 MATCHED_STATUS/LOSS_STATUSES와 같은 status 어휘)
    if bidirectional_flows and len(bidirectional_flows) == len(request_flows):
        capture_mode = "bidirectional"
    elif bidirectional_flows:
        capture_mode = "mixed"
    elif request_flows or reply_flows:
        capture_mode = "unidirectional"
    else:
        capture_mode = "none"

    # 손실은 요청과 응답이 모두 잡힌 흐름에서만 잴 수 있다. 한쪽만 잡힌 흐름은 응답이
    # 없었는지 캡처가 놓쳤는지 모르므로 손실률에서 빼고, 건수만 따로 알린다.
    answerable_losses = len(losses) - seq_gap_losses
    loss_base = len(pairs) + answerable_losses
    late_count = sum(1 for p in pairs if p.get("status") == LATE_STATUS)
    on_time_count = len(pairs) - late_count
    timeout_count = late_count + answerable_losses
    extra_stats = {
        "req_total_raw": req_total_raw,
        "req_retry_bit": req_retry_bit,
        "req_first_send": req_total_raw - req_retry_bit,
        "req_retry_skipped": req_retry_skipped,
        "reply_total_raw": reply_total_raw,
        "reply_retry_bit": reply_retry_bit,
        "reply_unique_count": len(reply_unique_keys),
        # 신규 필드
        "rtt_matched": len(pairs),
        "reply_timeout_sec": reply_timeout_sec,
        "on_time_count": on_time_count,
        "late_count": late_count,
        "timeout_count": timeout_count,
        "seq_gap_losses": seq_gap_losses,
        "unmeasurable_count": unmeasurable_count,
        # 손실률의 분모와, 응답을 한 번도 못 본 흐름의 요청 수.
        "loss_base": loss_base,
        "unanswered_requests": sum(
            d["unique_seqs"] for d in flow_diag if d["direction"] == "request-only"
        ),
        # Phase 2b 교차 검증 결과 — 양방향 흐름에서만 의미 있음
        "verified_cycle": verified_cycle_count,
        "reply_missing": reply_missing_count,      # req만 보임 = 확정 무선 손실 후보
        "request_missing": request_missing_count,  # reply만 보임 = 캡처 누락
        "fully_unobserved": fully_unobserved_count,  # 양쪽 모두 미관측 = 구분 불가
        "capture_mode": capture_mode,
        "flows": flow_diag,
    }
    stats = build_ping_stats(pairs, losses, extra=extra_stats)
    stats["loss_count"] = answerable_losses
    # None = 측정 불가. 0으로 두면 ping이 없는 캡처가 "손실 없음"으로 읽힌다.
    stats["loss_pct"] = (
        round(answerable_losses * 100 / loss_base, 2) if loss_base else None
    )
    stats["timeout_pct"] = (
        round(timeout_count * 100 / loss_base, 2) if loss_base else None
    )

    return {
        "full_list": full_list,
        "pairs": pairs,
        "losses": losses,
        "observations": observations,
        "stats": stats,
    }


def _observation_entry(
    f: Frame,
    roles: Dict[str, Dict[str, Any]],
    direction: str,
) -> Dict[str, Any]:
    """관찰됐지만 RTT 측정 불가한 ICMP 프레임 entry.

    direction: "request" (echo request만 캡처) | "reply" (echo reply만 캡처)
    """
    return {
        "status": OBSERVED_STATUS,
        "direction": direction,
        "icmp_type": f.icmp_type,  # "8"=request, "0"=reply
        "seq": f.icmp_seq,
        "ident": f.icmp_ident,
        "frame_num": f.number,
        "time": f.time_short,
        "epoch": f.epoch,
        "src": f.ip_src or "",
        "dst": f.ip_dst or "",
        "src_mac": mac_name(f.ta, roles) if f.ta else "",
        "dst_mac": mac_name(f.ra, roles) if f.ra else "",
        "has_retry": f.retry,
        "rssi": f.rssi_first,
    }


def _record_phantom_loss(
    losses: List[Dict[str, Any]],
    full_list: List[Dict[str, Any]],
    nearby_frames: List[Frame],
    missing_seq: int,
    direction: str,
) -> None:
    """seq gap으로 추정된 손실을 가상 entry로 기록.

    실제 frame이 없으므로 직전 frame의 메타데이터를 빌리고, 시각은 앞뒤 번호가 관측된
    시각 사이를 번호 비율로 나눠 추정한다. 직전 시각에 몰아 두면 긴 끊김이 한순간의
    손실이 되어 그 사이에 일어난 로밍과 겹치지 않는다.
    """
    if not nearby_frames:
        return
    # 빈칸 바로 앞뒤 seq의 frame을 찾는다
    anchor = nearby_frames[0]
    following = None
    best_diff = next_diff = None
    for f in nearby_frames:
        seq_n = _seq_int(f.icmp_seq)
        if seq_n is None or seq_n == missing_seq:
            continue
        diff = missing_seq - seq_n
        if diff > 0 and (best_diff is None or diff < best_diff):
            best_diff = diff
            anchor = f
        elif diff < 0 and (next_diff is None or -diff < next_diff):
            next_diff = -diff
            following = f
    estimated = anchor
    epoch = anchor.epoch
    if best_diff and next_diff and following is not None and following.epoch > epoch:
        epoch += (following.epoch - epoch) * best_diff / (best_diff + next_diff)
        estimated = replace(anchor, timestamp=_format_corrected_timestamp(epoch))
    entry = {
        "seq": str(missing_seq),
        "status": LOSS_GAP_STATUS,
        "epoch": epoch,
        "rtt_ms": None,
        "req_num": None,
        # 추정 손실은 실제 손실 프레임이 없으므로, 시간 근거가 된 anchor 프레임
        # 번호를 남겨 증거 소싱(ping_loss_evidence)이 frame_ref로 쓸 수 있게 한다.
        "anchor_num": anchor.number,
        "req_time": estimated.time_short,
        "reply_num": None,
        "reply_time": None,
        "src": anchor.ip_src if direction == "request" else anchor.ip_dst,
        "dst": anchor.ip_dst if direction == "request" else anchor.ip_src,
        "src_mac": "",
        "dst_mac": "",
        "has_retry": False,
        "req_rssi": None,
        "ident": anchor.icmp_ident,
        "gap_direction": direction,  # "request" | "reply"
    }
    full_list.append(entry)
    losses.append(entry)



def ping_pairs(ping: Dict[str, Any]) -> List[Dict[str, Any]]:
    """ping dict에서 매칭(RTT 측정) 목록.

    `pairs` 키가 있으면 그대로, 없으면 `full_list`에서 파생한다.

    build_ping_matches는 같은 entry **객체**를 full_list와 pairs/losses에 동시
    append한 뒤 각각 epoch 기준 안정 정렬한다 — 즉 pairs/losses는 full_list의
    status 필터 부분수열과 순서까지 동일하다(lockstep 불변식, PR #26,
    tests/test_ping_matching.py::TestLossesFullListLockstep). 파이썬 메모리에선
    참조 공유라 공짜지만 JSON으로는 full_list가 통째로 두 번 더 직렬화된다 —
    2시간 캡처 실측에서 structured.ping 32.8MB의 절반이 이 중복이었다.

    그래서 `_structured_ping`은 직렬화 결과에서 두 키를 빼고, 소비자는 이
    헬퍼로 파생한다. 필터가 곧 원래 부분수열이라 lockstep은 **구성상** 성립한다.
    구버전 result에는 두 키가 그대로 있으므로 그때는 저장된 값을 쓴다.
    """
    got = ping.get("pairs")
    if got is not None:
        return got
    return [
        e for e in (ping.get("full_list") or [])
        if isinstance(e, dict) and e.get("status") in (MATCHED_STATUS, LATE_STATUS)
    ]


def ping_losses(ping: Dict[str, Any]) -> List[Dict[str, Any]]:
    """ping dict에서 손실 목록(확정 loss + seq gap 추정 loss_gap).

    파생 규칙과 하위호환 근거는 `ping_pairs` docstring 참조.
    """
    got = ping.get("losses")
    if got is not None:
        return got
    return [
        e for e in (ping.get("full_list") or [])
        if isinstance(e, dict) and e.get("status") in LOSS_STATUSES
    ]
