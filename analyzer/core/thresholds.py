"""진단 임계값 단일 소스 (자동차 운용 기준).

동일 지표의 임계값이 SYSTEM_PROMPT·structured 진단·종합 진단에 제각각
하드코딩되어 판정이 상충하던 문제(예: retry 18.3%가 화면 '정상' / 리포트
'medium' / AI 프롬프트 '위험')를 막기 위해, 모든 소비자(ai/reviewer.py,
analyzer/web/structured.py, analyzer/core/modules/diagnosis.py 등)가
이 모듈의 상수만 참조한다.

심각도는 3단계: 'good'(양호) / 'warn'(주의) / 'danger'(위험).
경계값 자체는 항상 낮은 단계에 포함된다 (예: retry 20% → good, 40% → warn).
"""

# Retry율(%) — 분모는 한 장치 앞으로 보낸 데이터 프레임(Frame.is_unicast_data).
# 예전 기준 5%/15%는 ACK·Beacon까지 센 분모에 맞춘 값이라 함께 다시 정했다.
# 20%는 데이터망에서 흔히 쓰는 허용선이고, 40%는 운용 판단이다 — 실측 캡처 6건이
# 정상 15.6~17.2%, 재전송이 심한 쪽 44.9~54.4%로 갈려 그 사이에 둔다. 유선에서 잰
# ping 왕복 시간은 0~25%에서 그대로였고, 이 비율과 손실의 관계는 확인되지 않았다.
RETRY_BASIS = "unicast_data"
RETRY_BASIS_LABEL = "한 장치 앞으로 보낸 데이터 프레임"
RETRY_WARN_PCT = 20
RETRY_DANGER_PCT = 40
# 결과(overview.retry_policy)에 함께 저장하는 분모와 경계.
RETRY_POLICY = {
    "basis": RETRY_BASIS, "warn_pct": RETRY_WARN_PCT, "danger_pct": RETRY_DANGER_PCT,
}

# 짧은 구간(손실 순간 ±1초, 로밍 뒤 3초 등)에서 재전송 폭주를 원인으로 지목하는 경계.
# 구간이 짧으면 프레임이 몇 개뿐이라 한두 번의 재전송도 비율이 크다 — 최소 건수를 함께 본다.
RETRY_BURST_PCT = 60
RETRY_BURST_MIN_FRAMES = 3

# pcap 로밍 구간(ms) — gap 경고는 Auth→(Re)Assoc, 느림 판정은 관측 가능한
# 전체(Auth→4-way 완료)에 적용한다. 100ms는 기존 자동차 운용 기준이며 STA 로그가
# 없을 때의 폴백 판정으로 보존한다.
ROAM_GAP_WARN_MS = 50
ROAM_GAP_DANGER_MS = 100
ROAM_PCAP_TOTAL_SLOW_MS = ROAM_GAP_DANGER_MS

# STA 체감 로밍(ms) — wpa_supplicant의 ROAM 명령→CTRL-EVENT-CONNECTED.
# TEST9 실측 837건은 p50 96ms, p95 138ms, >150ms 19건(2.3%)이었다. 100ms를
# 느림으로 쓰면 360건(43.0%)이 뒤집혀 정상 중앙 집단을 이상으로 분류하므로,
# p95보다 약간 높은 150ms를 느린 로밍 운용 경계로 채택했다(2026-08-12 사용자 승인).
# 이 값은 실제 패킷 단절 시간이나 ITU 종단간 음성 지연과 같은 지표가 아니다.
STA_ROAM_SLOW_MS = 150

# Ping RTT 평균(ms) — 차내 제어/텔레메트리 트래픽 기준 30ms까지 양호,
# 80ms 초과면 실시간성 요구 애플리케이션에 위험.
RTT_WARN_MS = 30
RTT_DANGER_MS = 80

# Ping loss(%) — 1% 초과부터 재시도 부하 발생, 5% 초과는 링크 불안정.
LOSS_WARN_PCT = 1
LOSS_DANGER_PCT = 5

# RSSI(dBm) — -65dBm 이상이어야 HE(11ax) 고차 MCS 유지, -75dBm 미만은
# HE 송신 자체가 어려움(자동차 운용 기준).
RSSI_WARN_DBM = -65
RSSI_DANGER_DBM = -75

# HE MCS 평균 — 6 이상 양호, 3 미만이면 저차 변조 고착(링크 품질 위험).
MCS_WARN = 6
MCS_DANGER = 3


def _severity_high_bad(value, warn, danger) -> str:
    """값이 클수록 나쁜 지표의 심각도 (경계값은 낮은 단계에 포함)."""
    if value > danger:
        return "danger"
    if value > warn:
        return "warn"
    return "good"


def _severity_low_bad(value, warn, danger) -> str:
    """값이 작을수록 나쁜 지표의 심각도 (경계값은 낮은 단계에 포함)."""
    if value < danger:
        return "danger"
    if value < warn:
        return "warn"
    return "good"


def retry_limits(structured) -> tuple:
    """저장된 결과를 만들 때의 재시도율 (주의, 위험) 경계.

    overview.retry_policy가 없는 결과는 전체 프레임을 분모로 쓰고 5%/15%로 판정했다.
    저장된 비율에 새 경계를 대면 판정이 뒤집히므로 그때의 경계를 돌려준다.
    """
    policy = ((structured or {}).get("overview") or {}).get("retry_policy")
    if not isinstance(policy, dict):
        return 5, 15
    return policy["warn_pct"], policy["danger_pct"]


def retry_severity(pct) -> str:
    """Retry율(%) → 'good'|'warn'|'danger'."""
    return _severity_high_bad(pct, RETRY_WARN_PCT, RETRY_DANGER_PCT)


def retry_rate_score(pct) -> float:
    """Retry율(%) → 0~100점. 주의 경계는 75점, 위험 경계는 25점이다.

    예전 식(100 - 5×비율)이 예전 경계 5%·15%에서 주던 점수를 새 경계에서도 준다.
    """
    slope = 50 / (RETRY_DANGER_PCT - RETRY_WARN_PCT)
    return max(0, min(100, 75 - (pct - RETRY_WARN_PCT) * slope))


def is_retry_burst(retried, base, pct=RETRY_BURST_PCT) -> bool:
    """짧은 구간의 재전송이 pct%를 넘고, 낱개 재전송이 아닌가."""
    return retried >= RETRY_BURST_MIN_FRAMES and retried * 100 > pct * base


def roam_gap_severity(gap_ms) -> str:
    """로밍 gap(ms) → 'good'|'warn'|'danger'|'unknown'.

    gap_ms는 **None일 수 있다** — 그 로밍의 Auth 프레임이 캡처에 없어 시작 시각을
    모르는 경우다(roaming.pair_roaming_sequences). 모르는 값을 'good'으로 낙관하면
    실제로 느렸을 수도 있는 로밍이 정상으로 보고되므로 'unknown'으로 분리한다.
    """
    if gap_ms is None:
        return "unknown"
    return _severity_high_bad(gap_ms, ROAM_GAP_WARN_MS, ROAM_GAP_DANGER_MS)


def rtt_severity(avg_ms) -> str:
    """Ping RTT 평균(ms) → 'good'|'warn'|'danger'."""
    return _severity_high_bad(avg_ms, RTT_WARN_MS, RTT_DANGER_MS)


def loss_severity(pct) -> str:
    """Ping loss(%) → 'good'|'warn'|'danger'."""
    return _severity_high_bad(pct, LOSS_WARN_PCT, LOSS_DANGER_PCT)


def rssi_severity(dbm) -> str:
    """RSSI(dBm) → 'good'|'warn'|'danger'."""
    return _severity_low_bad(dbm, RSSI_WARN_DBM, RSSI_DANGER_DBM)


def mcs_severity(mcs) -> str:
    """HE MCS 평균 → 'good'|'warn'|'danger'."""
    return _severity_low_bad(mcs, MCS_WARN, MCS_DANGER)
