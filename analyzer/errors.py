"""에러 코드 카탈로그 — API 응답과 UI 안내의 단일 출처."""

from enum import Enum
from typing import Dict


class ErrorCode(str, Enum):
    TSHARK_MISSING = "TSHARK_MISSING"
    INVALID_EXT = "INVALID_EXT"
    INVALID_MAGIC = "INVALID_MAGIC"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    EMPTY_FILE = "EMPTY_FILE"
    TOO_MANY_FILES = "TOO_MANY_FILES"
    MERGECAP_MISSING = "MERGECAP_MISSING"
    MERGE_FAILED = "MERGE_FAILED"
    NO_FRAMES = "NO_FRAMES"
    INVALID_TIME_FILTER = "INVALID_TIME_FILTER"
    INVALID_PING_TIMEOUT = "INVALID_PING_TIMEOUT"
    INVALID_WPA_KEY = "INVALID_WPA_KEY"
    CANCELLED = "CANCELLED"
    ANALYSIS_NOT_FOUND = "ANALYSIS_NOT_FOUND"
    ANALYSIS_CORRUPTED = "ANALYSIS_CORRUPTED"
    INVALID_ANALYSIS_ID = "INVALID_ANALYSIS_ID"
    INCIDENT_NOT_FOUND = "INCIDENT_NOT_FOUND"
    CASEFILE_UNAVAILABLE = "CASEFILE_UNAVAILABLE"
    INDEPENDENT_VALIDATION_NOT_FOUND = "INDEPENDENT_VALIDATION_NOT_FOUND"
    INDEPENDENT_VALIDATION_FAILED = "INDEPENDENT_VALIDATION_FAILED"
    INDEPENDENT_VALIDATION_FILTERED = "INDEPENDENT_VALIDATION_FILTERED"
    AI_REVIEW_FAILED = "AI_REVIEW_FAILED"
    PDF_EXPORT_UNAVAILABLE = "PDF_EXPORT_UNAVAILABLE"
    PDF_RENDER_FAILED = "PDF_RENDER_FAILED"


ERROR_CATALOG: Dict[ErrorCode, Dict[str, str]] = {
    ErrorCode.TSHARK_MISSING: {
        "message": "tshark가 설치되어 있지 않습니다.",
        "hint": "apt install tshark (Debian/Ubuntu) 또는 brew install wireshark (macOS)로 설치하세요. 자동 감지가 안 되면 PCAP_TSHARK_PATH로 경로를 지정하세요.",
    },
    ErrorCode.INVALID_EXT: {
        "message": "지원하지 않는 파일 형식입니다.",
        "hint": ".pcap, .pcapng, .cap 확장자만 업로드 가능합니다.",
    },
    ErrorCode.INVALID_MAGIC: {
        "message": "유효한 pcap/pcapng 포맷이 아닙니다.",
        "hint": "file 명령 또는 tshark -r 로 파일이 실제 pcap인지 먼저 확인하세요.",
    },
    ErrorCode.FILE_TOO_LARGE: {
        "message": "업로드 파일이 최대 크기를 초과했습니다.",
        "hint": "config.py의 MAX_UPLOAD_SIZE를 조정하거나 tshark로 사전 필터링 후 업로드하세요.",
    },
    ErrorCode.EMPTY_FILE: {
        "message": "빈 파일입니다.",
        "hint": "유효한 pcap 파일을 업로드하세요.",
    },
    ErrorCode.TOO_MANY_FILES: {
        "message": "무선 캡처 파일이 너무 많습니다.",
        "hint": "무선 캡처는 최대 4개(기본 1개 + 추가 3개)까지 업로드할 수 있습니다.",
    },
    ErrorCode.MERGECAP_MISSING: {
        "message": "분할 캡처를 이어붙이려면 mergecap이 필요합니다.",
        "hint": "mergecap은 Wireshark에 tshark와 함께 설치됩니다(apt install wireshark-common). 설치할 수 없으면 파일을 하나만 올리거나, 미리 `mergecap -w 합친파일.pcapng 조각1 조각2 ...`로 합쳐서 올리세요.",
    },
    ErrorCode.MERGE_FAILED: {
        "message": "분할 캡처를 이어붙이지 못했습니다.",
        "hint": "조각 파일들이 같은 링크 계층(예: 전부 802.11 monitor)인지 확인하세요. 서로 다른 encapsulation은 하나로 합칠 수 없습니다.",
    },
    ErrorCode.NO_FRAMES: {
        "message": "프레임을 추출하지 못했습니다.",
        "hint": "tshark 경로 또는 pcap 파일 상태를 확인하세요. 결과 JSON의 tshark_version으로 호환성을 점검하세요.",
    },
    ErrorCode.INVALID_TIME_FILTER: {
        "message": "시간 필터를 해석할 수 없습니다.",
        "hint": "시작/종료 시각은 \"YYYY-MM-DD HH:MM[:SS]\" 형식으로 입력하세요(초는 생략 가능).",
    },
    ErrorCode.INVALID_PING_TIMEOUT: {
        "message": "Ping timeout 값이 올바르지 않습니다.",
        "hint": "0초 초과 30초 이하의 숫자를 입력하세요. 기본값은 1초입니다.",
    },
    ErrorCode.INVALID_WPA_KEY: {
        "message": "Wi-Fi 암호나 SSID에 큰따옴표(\")가 있어 복호화할 수 없습니다. 두 칸을 비우면 복호화하지 않고 분석합니다.",
        "hint": "tshark가 큰따옴표가 든 암호와 SSID를 받지 못합니다.",
    },
    ErrorCode.CANCELLED: {
        "message": "분석이 취소되었습니다.",
        "hint": "",
    },
    ErrorCode.ANALYSIS_NOT_FOUND: {
        "message": "분석 결과를 찾을 수 없습니다.",
        "hint": "분석 ID가 정확한지, data/analyses/에 JSON 파일이 존재하는지 확인하세요.",
    },
    ErrorCode.ANALYSIS_CORRUPTED: {
        "message": "분석 결과 파일을 읽을 수 없습니다.",
        "hint": "data/analyses/의 해당 JSON이 손상되었거나 인코딩이 올바르지 않습니다. 파일 상태를 확인하거나 재분석하세요.",
    },
    ErrorCode.INVALID_ANALYSIS_ID: {
        "message": "잘못된 분석 ID입니다.",
        "hint": "경로 구분자나 상위 참조(..)가 포함된 ID는 차단됩니다.",
    },
    ErrorCode.INCIDENT_NOT_FOUND: {
        "message": "요청한 incident를 찾을 수 없습니다.",
        "hint": "incident_id를 확인하거나 기본 incident로 다시 요청하세요.",
    },
    ErrorCode.CASEFILE_UNAVAILABLE: {
        "message": "casefile을 생성할 수 없습니다.",
        "hint": "분석 JSON의 structured.ping 필드 유효성을 확인하세요.",
    },
    ErrorCode.INDEPENDENT_VALIDATION_NOT_FOUND: {
        "message": "독립 로밍 검증 결과가 없습니다.",
        "hint": "새 분석 업로드 시 '독립 로밍 교차검증 실행'을 선택하세요. 원본 pcap은 분석 후 삭제되므로 기존 결과에는 사후 실행할 수 없습니다.",
    },
    ErrorCode.INDEPENDENT_VALIDATION_FAILED: {
        "message": "독립 로밍 검증 보고서를 생성하지 못했습니다.",
        "hint": "분석 결과 화면의 검증 실패 사유를 확인하고, 무선 pcap과 STA wpa.log를 포함해 다시 실행하세요.",
    },
    ErrorCode.INDEPENDENT_VALIDATION_FILTERED: {
        "message": "필터가 적용된 분석에는 독립 전수검증을 함께 실행할 수 없습니다.",
        "hint": "MAC/IP/시작·종료 시간 필터를 비우거나 독립 로밍 교차검증 선택을 해제하세요. 전수검증은 원본 전체 구간을 분석기 결과와 대조해야 합니다.",
    },
    ErrorCode.AI_REVIEW_FAILED: {
        "message": "AI 리뷰 실행에 실패했습니다.",
        "hint": "API 키와 모델 설정을 확인하고 외부 네트워크 연결을 점검하세요.",
    },
    ErrorCode.PDF_EXPORT_UNAVAILABLE: {
        "message": "PDF 변환 엔진이 설치되어 있지 않습니다.",
        "hint": "pip install -r requirements-pdf.txt && playwright install chromium 으로 설치하세요(인터넷 필요). 오프라인 환경에서는 인쇄용 리포트(/analysis/{id}/report)를 열어 브라우저 인쇄(Ctrl+P)로 PDF 저장하세요.",
    },
    ErrorCode.PDF_RENDER_FAILED: {
        "message": "PDF 생성에 실패했습니다.",
        "hint": "playwright install chromium 으로 브라우저 설치를 확인하고, Linux 서버라면 fonts-noto-cjk 등 한글 폰트 설치를 점검하세요.",
    },
}


def error_payload(code: ErrorCode, extra_message: str = "") -> Dict[str, str]:
    """code/message/hint 3필드 응답 payload 생성."""
    entry = ERROR_CATALOG[code]
    msg = entry["message"]
    if extra_message:
        msg = f"{msg} {extra_message}"
    return {
        "error": msg,
        "code": code.value,
        "hint": entry["hint"],
    }
