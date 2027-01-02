"""AI 리뷰 실행기."""
import config
from analyzer.core.thresholds import (
    LOSS_DANGER_PCT,
    LOSS_WARN_PCT,
    MCS_DANGER,
    MCS_WARN,
    ROAM_GAP_DANGER_MS,
    ROAM_GAP_WARN_MS,
    STA_ROAM_SLOW_MS,
    RSSI_DANGER_DBM,
    RSSI_WARN_DBM,
    RTT_DANGER_MS,
    RTT_WARN_MS,
    RETRY_POLICY,
    retry_limits,
)
from analyzer.core.modules.roaming import STA_SLOW_POLICY
from .provider import call_ai
from .prompts import build_review_prompt

_SYSTEM_PROMPT_HEAD = (
    "당신은 자동차 WiFi 네트워크 전문 분석가입니다. "
    "대상 칩셋은 Marvell 88Q9098 (IEEE 802.11a/b/g/n/ac/ax, 2x2 MIMO, "
    "최대 2.4GHz 600Mbps · 5GHz 1.2Gbps). "
    "차량 환경 특성: 빈번한 로밍, 다중 AP, RSSI 급변, 레거시/HE 모드 혼재, "
    "OBE/RSU(C-V2X/WAVE) 간섭, 펌웨어/드라이버 호환성 이슈가 흔함.\n\n"
    "## 진단 임계값 (자동차 운용 기준)\n"
)

_SYSTEM_PROMPT_ROAM = (
    f"- 로밍 gap_ms: ≤{ROAM_GAP_WARN_MS}ms 양호 / "
    f"{ROAM_GAP_WARN_MS}~{ROAM_GAP_DANGER_MS}ms 주의 / "
    f">{ROAM_GAP_DANGER_MS}ms 위험(전체 소요의 하한)\n"
)

_SYSTEM_PROMPT_TAIL = (
    f"- Ping RTT: avg ≤{RTT_WARN_MS}ms 양호 / {RTT_WARN_MS}~{RTT_DANGER_MS}ms 주의"
    f" / >{RTT_DANGER_MS}ms 위험\n"
    f"- Ping loss: ≤{LOSS_WARN_PCT}% 양호 / {LOSS_WARN_PCT}~{LOSS_DANGER_PCT}% 주의"
    f" / >{LOSS_DANGER_PCT}% 위험\n"
    f"- RSSI: ≥{RSSI_WARN_DBM}dBm 양호 / {RSSI_WARN_DBM}~{RSSI_DANGER_DBM} 주의"
    f" / <{RSSI_DANGER_DBM} 위험 (HE 송신 어려움)\n"
    f"- MCS 평균: HE {MCS_WARN} 이상 양호 / {MCS_DANGER}~{MCS_WARN} 주의"
    f" / <{MCS_DANGER} 위험\n\n"
    "## 응답 규칙\n"
    "- 한국어로 답변.\n"
    "- 진단은 반드시 제공된 데이터의 구체적 수치를 인용 (예: 'AP2 retry 25%').\n"
    "- 조치 방안에는 파라미터 값/AP 설정/펌웨어 옵션 등 실행 가능한 액션을 포함.\n"
    "- 추측은 명시 (예: '캡처 한계로 단정 불가, 모니터 채널 확인 권장').\n"
    "- '측정 불가'로 적힌 항목은 0%나 정상으로 보지 말고, 무엇을 더 캡처해야 하는지 적는다.\n\n"
    "## 종합 결론(correlation) 응답 형식\n"
    "USER 프롬프트에 `### 종합 결론(다중 신호 결합...)` 섹션이 있으면, 각 항목\n"
    "(`#### C1`, `#### C2` ...)에 대해 아래 헤더 형식으로 답하세요:\n\n"
    "### C{n}: {title} (conf={confidence})\n"
    "- **가능한 가설**: 결합 신호 패턴에서 추정되는 원인 1~2가지. 단정 X, 측정치 인용 O.\n"
    "- **대안 해석**: 이 패턴이 사용자 측 설정(bgscan threshold, mlan/mwifiex 파라미터,\n"
    "  wpa_supplicant 옵션 등)이나 환경(혼잡, 간섭) 변화로 발생했을 가능성.\n"
    "  88Q9098 칩셋도 사용자 설정으로 동작이 바뀌므로 단일 칩셋 가정은 피할 것.\n"
    "- **추가 검증**: 결론을 입증/반박하기 위해 봐야 할 데이터·캡처 (예: `dmesg | grep mlan0`,\n"
    "  AP beacon timing, 같은 환경의 다른 STA 동시 캡처 등).\n\n"
    "correlation이 0건이면 이 섹션 자체를 생략하고 1~5번 항목만 작성."
)


def build_system_prompt(structured: dict) -> str:
    """분석 당시 재시도율·로밍 판정 정책과 일치하는 SYSTEM 프롬프트를 만든다.

    구버전 결과에는 ``slow_policy``가 없고 저장 당시 pcap 전체 소요 100ms만으로
    판정했다. 여기에 신규 STA 150ms 우선 정책을 주입하면 USER 프롬프트와 모순되므로
    정책 키가 명시된 신규 결과에만 신규 문구를 사용한다.
    """
    roaming = structured.get("roaming") if isinstance(structured, dict) else None
    sta_policy = (
        isinstance(roaming, dict)
        and roaming.get("slow_policy") == STA_SLOW_POLICY
    )
    if sta_policy:
        slow_rule = (
            f"- 느린 로밍: STA 로그 매칭 시 ROAM 명령→CONNECTED "
            f">{STA_ROAM_SLOW_MS}ms; 로그 미매칭 시 pcap Auth→4-way 완료 "
            f">{ROAM_GAP_DANGER_MS}ms\n"
        )
    else:
        slow_rule = (
            f"- 느린 로밍: pcap Auth→4-way 완료 >{ROAM_GAP_DANGER_MS}ms "
            "(구버전 저장 결과 정책; STA 체감값으로 재판정하지 않음)\n"
        )
    warn, danger = retry_limits(structured if isinstance(structured, dict) else None)
    retry_rule = f"- Retry율: ≤{warn}% 양호 / {warn}~{danger}% 주의 / >{danger}% 위험\n"
    return (
        _SYSTEM_PROMPT_HEAD + retry_rule + _SYSTEM_PROMPT_ROAM + slow_rule + _SYSTEM_PROMPT_TAIL
    )


# 외부 import 하위호환과 임계값 기준 테스트용. 신규 분석의 canonical 정책을 나타낸다.
SYSTEM_PROMPT = build_system_prompt({
    "overview": {"retry_policy": RETRY_POLICY},
    "roaming": {"slow_policy": STA_SLOW_POLICY},
})


async def run_review(structured: dict) -> dict:
    """AI 리뷰를 실행하고 결과를 반환한다."""
    provider = config.get("ai_provider")
    api_key = config.get("ai_api_key")
    model = config.get("ai_model")

    if not provider:
        return {"error": "AI 설정이 없습니다. 설정 페이지에서 프로바이더를 선택하세요."}
    # claude_cli는 OAuth 기반이라 API 키 불필요
    if provider != "claude_cli" and not api_key:
        return {"error": "API 키가 없습니다. 설정 페이지에서 입력하세요."}

    prompt = build_review_prompt(structured)
    response = await call_ai(
        provider, api_key, model, prompt, build_system_prompt(structured)
    )
    return {"review": response, "prompt_used": prompt}
