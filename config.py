"""설정 관리 — JSON 파일 + 환경변수 폴백."""
import errno
import json
import os
import platform
import shutil
import time
import uuid
from pathlib import Path
from typing import Optional

CONFIG_PATH = Path(__file__).parent / "config.local.json"
DATA_DIR = Path(__file__).parent / "data" / "analyses"

# 업로드 크기 제한 (bytes) — max_upload_size()를 호출하는 게 권장
# 환경변수 PCAP_MAX_UPLOAD_MB 또는 config.local.json의 'max_upload_mb' 키로 오버라이드 가능.
#
# 기본 1GB: 실측 기준 2시간 무선 모니터 캡처가 311MB(143만 프레임, 200 fps)라
# 구 기본값 200MB로는 2시간짜리를 업로드 단계에서 거부했다. 유선 미러 캡처는
# 같은 2시간이 133MB로 훨씬 가볍다. 4시간대까지 여유를 두되 무한은 아니다 —
# 업로드는 임시 파일로 디스크에 한 벌 쓰이고 다중 무선은 파일별로 이 상한이
# 각각 적용되므로(최대 4개), 디스크 여유가 적은 호스트는 이 값을 낮춰 잡는다.
DEFAULT_MAX_UPLOAD_SIZE = 1024 * 1024 * 1024  # 1GB (기본)
MAX_UPLOAD_SIZE = DEFAULT_MAX_UPLOAD_SIZE  # 하위호환 (직접 참조 자제)

# 동시에 돌리는 분석 수. 분석 하나가 2시간 캡처에서 메모리를 2GB 안팎(추정) 쓴다.
DEFAULT_MAX_CONCURRENT_ANALYSES = 2


def _read_file() -> dict:
    """설정 파일의 내용. 없으면 빈 dict, 있는데 읽지 못하면 ValueError나 OSError."""
    if not CONFIG_PATH.exists():
        return {}
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))  # 메모장이 붙이는 BOM 허용
    if not isinstance(data, dict):
        raise ValueError("설정 파일은 JSON 객체여야 한다")
    return data


def _load_file() -> dict:
    try:
        return _read_file()
    except (ValueError, OSError):
        return {}


def is_file_readable() -> bool:
    """False면 설정이 비어 보여도 정하지 않은 것이 아니라 읽지 못한 것이다."""
    try:
        _read_file()
    except (ValueError, OSError):
        return False
    return True


def get(key: str, default: str = "") -> str:
    """환경변수 우선, 없으면 config 파일, 없으면 default."""
    env_key = f"PCAP_{key.upper()}"
    env_val = os.environ.get(env_key)
    if env_val is not None:
        return env_val
    return _load_file().get(key, default)


#: Windows에서 백신이나 다른 요청이 잠깐 열어 둔 파일을 다시 바꿔 보는 횟수와 간격
_REPLACE_TRIES = 10
_REPLACE_WAIT_SEC = 0.05


def write_text_atomic(path: Path, text: str) -> None:
    """옆에 다 쓴 뒤 이름을 바꿔, 중간에 끊겨도 원래 파일이 그대로 남게 한다."""
    target = path.resolve()
    # 이름 바꾸기는 폴더 권한만 본다. 일부러 읽기 전용으로 둔 파일은 전처럼 거부한다.
    if target.exists() and not os.access(target, os.W_OK):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(target))
    tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    try:
        with open(tmp, "x", encoding="utf-8") as f:
            if target.exists():
                os.chmod(tmp, target.stat().st_mode & 0o777)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        for left in reversed(range(_REPLACE_TRIES)):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if not left:
                    raise
                time.sleep(_REPLACE_WAIT_SEC)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def set_values(values: dict) -> None:
    """한 번에 저장해, 끊겨도 새 값과 예전 값이 섞이지 않게 한다."""
    data = _read_file()  # 읽지 못한 파일을 빈 설정으로 덮어쓰지 않는다
    data.update(values)
    write_text_atomic(CONFIG_PATH, json.dumps(data, indent=2, ensure_ascii=False))


def get_all() -> dict:
    return _load_file()


# Windows에서 Wireshark 기본 설치 경로
_WIN_TSHARK_PATHS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]


def detect_tshark() -> Optional[str]:
    """tshark 실행 경로를 찾는다. 없으면 None."""
    configured = get("tshark_path")
    if configured and shutil.which(configured):
        return configured
    found = shutil.which("tshark")
    if found:
        return found
    # Windows 기본 경로 폴백
    if platform.system() == "Windows":
        for p in _WIN_TSHARK_PATHS:
            if Path(p).exists():
                return p
    return None


def detect_mergecap() -> Optional[str]:
    """mergecap 실행 경로를 찾는다. 없으면 None.

    분할 캡처(스니퍼 파일 로테이션으로 쪼개진 연속 캡처) 조각들을 하나로
    이어붙일 때 쓴다. mergecap은 Wireshark가 tshark와 함께 설치하므로 먼저
    **감지된 tshark와 같은 디렉터리**를 본다 — PATH에 없는 경로(Windows 기본
    설치 경로, 사용자가 설정으로 지정한 경로)에서도 짝을 찾기 위함이다.
    그다음 PATH를 본다.
    """
    configured = get("mergecap_path")
    if configured and shutil.which(configured):
        return configured
    tshark = detect_tshark()
    if tshark:
        sibling = Path(tshark).resolve().parent / (
            "mergecap.exe" if platform.system() == "Windows" else "mergecap"
        )
        if sibling.exists():
            return str(sibling)
    return shutil.which("mergecap")


def ensure_data_dir() -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DATA_DIR


#: 결과 JSON 옆에 두는 홈 화면용 경량 메타 사이드카의 접미사.
#: 본 결과(`{id}.json`)와 같은 디렉터리에 살지만 `*.json` 목록에서는 반드시
#: 걸러야 한다 — 그러지 않으면 사이드카 자체가 분석 결과로 잡힌다.
ANALYSIS_META_SUFFIX = ".meta.json"


def analysis_meta_path(analysis_id: str) -> Path:
    """분석 id에 대한 메타 사이드카 경로.

    홈 화면은 결과 목록에 id/pcap_name/frame_count/analyzed_at 4개 필드만 쓰는데,
    이걸 위해 결과 JSON 전체(2시간 캡처는 33MB)를 파싱하면 저장 건수에 비례해
    느려진다(실측 45건 847MB에서 8.6초). 저장 시점에 이 사이드카를 함께 써두고
    홈은 그것만 읽는다.

    경로 검증은 `safe_analysis_path`와 같은 규칙을 재사용한다 — 그 함수가 None을
    주는 id(경로 탈출 등)에는 사이드카 경로도 만들지 않는다.
    """
    base = safe_analysis_path(analysis_id)
    if base is None:
        raise ValueError(f"잘못된 분석 id: {analysis_id!r}")
    return base.with_suffix("").with_name(base.stem + ANALYSIS_META_SUFFIX)


def is_analysis_meta(path: Path) -> bool:
    """결과 목록 글롭에서 사이드카를 걸러내기 위한 판별."""
    return path.name.endswith(ANALYSIS_META_SUFFIX)


def max_upload_size() -> int:
    """업로드 상한 (bytes). 환경변수 → config.local.json → 기본값 순."""
    raw = get("max_upload_mb", "").strip()
    if raw:
        try:
            mb = int(raw)
            if mb > 0:
                return mb * 1024 * 1024
        except ValueError:
            pass
    return DEFAULT_MAX_UPLOAD_SIZE


def max_concurrent_analyses() -> int:
    """동시에 돌리는 분석 수. 1보다 작거나 숫자가 아니면 기본값."""
    try:
        limit = int(str(get("max_concurrent_analyses")).strip())
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_ANALYSES
    return limit if limit > 0 else DEFAULT_MAX_CONCURRENT_ANALYSES


def is_offline_assets() -> bool:
    """CDN 대신 static/vendor/의 로컬 에셋을 사용할지 여부.

    기본값 True (폐쇄망/오프라인 안전). 명시적으로 'false'로 지정한 경우에만
    CDN(online) 모드로 동작한다. (부재/빈값/그 외 값은 모두 offline)
    """
    return get("ui_offline_assets", "true").strip().lower() != "false"


def admin_password() -> str:
    """설정 화면을 여는 관리자 비밀번호. 정하지 않았으면 빈 문자열."""
    return str(get("admin_password") or "").strip()


def mask_secret(value: str) -> str:
    """민감값을 UI 노출용으로 마스킹. 빈 값이면 빈 문자열, 짧으면 '저장됨'만."""
    if not value:
        return ""
    if len(value) < 8:
        return "저장됨"
    return f"저장됨 (****{value[-5:]})"


def safe_analysis_path(analysis_id: str) -> Optional[Path]:
    """analysis_id에 대한 안전한 JSON 경로 반환. 유효하지 않으면 None.

    data/analyses 디렉토리 밖으로 탈출하는 id, 경로 구분자/상위 참조/널바이트
    포함 id는 모두 거부한다.
    """
    if not analysis_id:
        return None
    if any(ch in analysis_id for ch in ("/", "\\", "\0")):
        return None
    if ".." in analysis_id:
        return None
    data_dir = ensure_data_dir().resolve()
    candidate = (data_dir / f"{analysis_id}.json").resolve()
    try:
        candidate.relative_to(data_dir)
    except ValueError:
        return None
    return candidate
