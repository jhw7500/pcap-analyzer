"""RSSI 급강하 탐지 — 이어진 하락은 급강하로, 돌아온 흔들림은 참고 수치로 낸다."""
from bisect import bisect_left, bisect_right
from statistics import median
from typing import Any, Dict, List, Optional

DROP_DB = 10
# 급강하는 앞뒤 이만큼의 초를 비교한다.
SIDE_SEC = 3
# 이보다 오래 안 보인 사이에 무슨 일이 있었는지는 모른다 — 그 너머와는 비교하지 않는다.
MAX_GAP_SEC = 5
# 하락의 시작과 끝을 짚을 때 앞뒤 수준과 이만큼 차이 나는 초까지 같은 수준으로 본다.
EDGE_DB = 3
# 순간 하락의 앞뒤를 이만큼의 초까지 넓게 보아, 이어진 하락의 한 대목인지 가린다.
TREND_SEC = 10


def _drop_from(point: Dict[str, Any]) -> Optional[float]:
    """순간 하락의 '하락 전' 대표값 — 버킷 최대값(없으면 대표 rssi).

    rssi_timeline은 1초 버킷 집계다(`structured._bucket_rssi_timeline`). 버킷
    평균끼리 비교하면 1초 안에서 일어난 하락이 평균에 묻혀 사라진다. 버킷
    최대 → 이후 버킷 최소를 비교해야 원샘플 시계열에서 '5초 내 임의의 두 샘플
    간 10dB 하락'을 잡던 감도를 잃지 않는다.

    구버전 결과(프레임당 원샘플)에는 rssi_max가 없어 rssi로 폴백한다 — 그 경우
    값 자체가 원샘플이라 이전과 완전히 동일하게 판정된다.
    """
    value = point.get("rssi_max")
    return point.get("rssi") if value is None else value


def _drop_to(point: Dict[str, Any]) -> Optional[float]:
    """순간 하락의 '하락 후' 대표값 — 버킷 최소값(없으면 대표 rssi)."""
    value = point.get("rssi_min")
    return point.get("rssi") if value is None else value


def _level(points: List[Dict[str, Any]], k: int, step: int, size: int = SIDE_SEC,
           stop: Optional[float] = None) -> List[float]:
    """k번째 초부터 step 방향으로, 끊기지 않고 본 최대 size초의 신호. 10초나 stop 시각 너머는 보지 않는다."""
    level, origin = [points[k]["rssi"]], points[k]["epoch"]
    while (len(level) < size and 0 <= k + step < len(points)
           and abs(points[k + step]["epoch"] - points[k]["epoch"]) <= MAX_GAP_SEC
           and abs(points[k + step]["epoch"] - origin) <= TREND_SEC
           and (stop is None or (stop - points[k + step]["epoch"]) * step >= 0)):
        k += step
        level.append(points[k]["rssi"])
    return level


def _fell_fast(high: List[Dict[str, Any]], low: List[Dict[str, Any]]) -> bool:
    """5초 안에 10dB가 떨어졌는가 — 드문드문 잡힌 장치는 비교하는 초들이 더 넓게 퍼져 있다."""
    return any(round(h["rssi"] - v["rssi"], 1) >= DROP_DB and v["epoch"] - h["epoch"] <= MAX_GAP_SEC
               for h in high for v in low)


def _sustained_drops(points: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """앞뒤 3초의 중간값이 10dB 이상 떨어진 곳. 한 번의 하락은 한 건이다.

    순간 하락으로 세면 평소의 흔들림(1초 안에서 15dB 안팎)만으로도 장치마다 분당
    스무 건 넘게 잡혀, 모든 장치에 '신호 급강하 높음'이 붙는다.
    """
    cliffs: List[Dict[str, Any]] = []
    first = last = -len(points)
    for i in range(SIDE_SEC, len(points) - SIDE_SEC + 1):
        high, low = _level(points, i - 1, -1), _level(points, i, 1)
        before, after = median(high), median(low)
        if (round(before - after, 1) < DROP_DB or min(len(high), len(low)) < SIDE_SEC
                or not _fell_fast(points[i - SIDE_SEC:i], points[i:i + SIDE_SEC])):
            continue
        if i - last > SIDE_SEC:
            first = i
            cliffs.append({"rssi_before": before, "rssi_after": after})
        c = cliffs[-1]
        last = i
        c["rssi_after"] = min(c["rssi_after"], after)
        c["drop_db"] = round(c["rssi_before"] - c["rssi_after"], 1)
        # 아직 높던 마지막 초부터 다 떨어진 첫 초까지 — 떨어진 순간이 이 안에 있다.
        end = next(k for k in range(first, len(points)) if points[k]["rssi"] <= c["rssi_after"] + EDGE_DB)
        start = next(k for k in range(end - 1, -1, -1) if points[k]["rssi"] >= c["rssi_before"] - EDGE_DB)
        c["epoch"] = points[start]["epoch"]
        c["duration_sec"] = round(points[end]["epoch"] - c["epoch"], 2)
    return cliffs


def _came_back(points: List[Dict[str, Any]], i: int, j: int,
               since: Optional[float], until: Optional[float]) -> bool:
    """i번째 초에서 j번째 초로 떨어진 신호가 곧 제 수준으로 돌아왔는가.

    흔들리면서 천천히 떨어지면 1~2초 만에 10dB가 벌어져 앞뒤 3초는 몇 dB밖에 다르지
    않다. 그 3초가 제 수준이 아니면 앞뒤 10초를 견주어 하락이 이어졌는지 본다. 이미 센
    급강하의 낙폭까지 더하지 않도록 앞 급강하의 끝(since)과 뒤 급강하의 시작(until)에서 멈춘다.
    """
    before, after = _level(points, i, -1), _level(points, j, 1)
    if i == j and len(before) == len(after) == 1:
        return False  # 앞뒤가 비어 있어 돌아왔는지 볼 수 없다
    fall = round(median(before) - median(after), 1)
    if EDGE_DB < fall < DROP_DB:
        fall = round(median(_level(points, i, -1, TREND_SEC, since))
                     - median(_level(points, j, 1, TREND_SEC, until)), 1)
    return fall < DROP_DB


def _momentary_drops(timeline: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """5초 안에서 가장 센 값과 가장 약한 값이 10dB 이상 벌어진 곳."""
    cliffs = []
    i = 0
    while i < len(timeline):
        rssi_i = _drop_from(timeline[i])
        if rssi_i is None:
            i += 1
            continue
        # 자기 버킷 안에서 시작하고 끝난 급락(1초 미만)은 이 루프가 보지 못한다 —
        # 아래 별도 패스에서 처리한다. 여기서 j=i부터 보게 하면 skip-ahead(i = j)가
        # 무력화돼 건너뛰던 구간이 다시 스캔되고, 같은 절벽이 여러 번 계상된다
        # (실측 2시간 캡처에서 STA당 2,419건 → 4,310건으로 부풀었다).
        j = i + 1
        while j < len(timeline) and timeline[j]["epoch"] - timeline[i]["epoch"] <= 5.0:
            rssi_j = _drop_to(timeline[j])
            if rssi_j is not None and rssi_i - rssi_j >= DROP_DB:
                cliffs.append({
                    "epoch": timeline[i]["epoch"],
                    "rssi_before": rssi_i,
                    "rssi_after": rssi_j,
                    "drop_db": rssi_i - rssi_j,
                    "duration_sec": round(timeline[j]["epoch"] - timeline[i]["epoch"], 2),
                })
                i = j  # skip ahead
                break
            j += 1
        i += 1

    # 버킷 **내부** 급락 — 1초 안에서 떨어졌다 회복한 경우.
    # rssi_timeline이 1초 버킷 집계로 바뀌면서 위 루프로는 어느 쌍과도 비교되지
    # 않아 통째로 사라졌다(원샘플 시절에는 잡히던 하락이다). 버킷이 min/max를
    # 함께 담고 있으므로 자기 버킷의 max↔min만 보면 복원된다.
    #
    # **별도 패스인 이유**: 위 루프에 끼워 넣으면 skip-ahead가 무력화돼 같은
    # 절벽이 중복 계상된다. 그리고 이미 보고된 절벽 구간 **안**에 들어가는
    # 버킷은 건너뛴다 — 하강 도중의 버킷은 당연히 max-min이 크므로, 그대로
    # 세면 하나의 절벽을 구간 길이만큼 반복해서 세게 된다.
    # 위 루프는 절벽을 찾으면 끝 버킷까지 건너뛰므로(`i = j`) 보고된 구간들은
    # 서로 겹치지 않고 시작 시각 오름차순이다 — 후보 하나만 bisect로 짚으면
    # 포함 여부가 확정된다. 전수 비교(any)로 두면 버킷 7,200개 × 절벽 수천 건이라
    # 2시간 캡처에서만 수천만 번 비교가 된다.
    starts = [c["epoch"] for c in cliffs]
    ends = [c["epoch"] + c["duration_sec"] for c in cliffs]
    for point in timeline:
        hi, lo = _drop_from(point), _drop_to(point)
        if hi is None or lo is None or hi - lo < DROP_DB:
            continue
        ep = point["epoch"]
        idx = bisect_right(starts, ep) - 1
        if idx >= 0 and ends[idx] >= ep:
            continue
        cliffs.append({
            "epoch": ep,
            "rssi_before": hi,
            "rssi_after": lo,
            "drop_db": hi - lo,
            "duration_sec": 0.0,     # 같은 버킷 = 1초 미만
        })
    return cliffs


def analyze_signal_cliffs(signal_data: Dict[str, Any]) -> Dict[str, Any]:
    """STA별 급강하 목록(cliffs)과, 급강하로 세지 않은 순간 하락.

    순간 하락 가운데 신호가 돌아온 것은 흔들림으로 횟수와 최대 폭만 낸다(momentary).
    돌아왔다고 말할 수 없는 것 — 급강하 기준보다 천천히 떨어졌거나 앞뒤로 신호가
    드문드문 잡힌 것 — 은 흔들림이라고 하지 않고 시각과 함께 따로 낸다(unclear).
    """
    result = {}
    for sta_name, sta_info in signal_data.get("stas", {}).items():
        timeline = sta_info.get("rssi_timeline", [])
        if len(timeline) < 10:
            result[sta_name] = {"cliffs": []}
            continue
        points = [p for p in timeline if p.get("rssi") is not None]
        epochs = [p["epoch"] for p in points]
        cliffs = _sustained_drops(points)
        swings: List[float] = []
        unclear: List[Dict[str, Any]] = []
        k = 0  # 둘 다 시간순이라 지나간 급강하는 다시 볼 필요가 없다
        for m in sorted(_momentary_drops(points), key=lambda m: m["epoch"]):
            end = m["epoch"] + m["duration_sec"]
            while k < len(cliffs) and cliffs[k]["epoch"] + cliffs[k]["duration_sec"] < m["epoch"]:
                k += 1
            if k < len(cliffs) and cliffs[k]["epoch"] <= end:
                continue  # 이미 급강하로 셌다
            since = cliffs[k - 1]["epoch"] + cliffs[k - 1]["duration_sec"] if k else None
            until = cliffs[k]["epoch"] if k < len(cliffs) else None
            if _came_back(points, bisect_left(epochs, m["epoch"]), bisect_right(epochs, end) - 1, since, until):
                swings.append(m["drop_db"])
            else:
                unclear.append(m)
        result[sta_name] = {
            "cliffs": cliffs,
            "momentary": {"count": len(swings), "max_db": max(swings, default=0)},
            "unclear": unclear,
        }
    return result
