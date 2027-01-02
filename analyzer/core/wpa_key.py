"""Wi-Fi 암호를 tshark에 파일로 넘긴다. 실행 인자는 서버의 다른 사용자도 볼 수 있다."""
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, Optional
from urllib.parse import quote

_KEY_FILE = "80211_keys"


def encode_wpa_field(value: str) -> str:
    """tshark `80211_keys` 의 `wpa-pwd` 레코드에 넣을 수 있게 퍼센트 인코딩한다.

    tshark 는 이 필드를 퍼센트 디코딩한 뒤 `passphrase:ssid` 로 쪼갠다. 그대로 넣으면
    `:` 와 한글은 오류가 되고, `"` 는 레코드를 끊으며, `%` 와 역슬래시, 맨 앞뒤 공백은
    오류도 없이 다른 키가 될 수 있다(4.4.9 실측). 영문자·숫자와 `_.-~` 만 남기고 모두 바꾼다.
    """
    return quote(value, safe="")


def wpa_key_problem(passphrase: str, ssid: str) -> str:
    """tshark가 받지 않는 길이면 사용자에게 보일 이유, 아니면 빈 문자열.

    길이가 틀린 키를 파일로 주면 tshark는 복호화하지 않고도 종료 코드 0으로 끝난다.
    """
    if not (passphrase and ssid):
        return ""
    if not 8 <= len(passphrase.encode()) <= 63:
        return "Wi-Fi 암호는 8~63바이트여야 하는데 길이가 맞지 않아 복호화하지 않았다"
    if len(ssid.encode()) > 32:
        return "SSID는 32바이트까지인데 길이가 맞지 않아 복호화하지 않았다"
    return ""


def _copy_personal_settings(tshark_path: str, folder: Path) -> str:
    """개인 Wireshark 설정 파일을 folder로 복사하고, 거기 저장된 키를 돌려준다.

    설정 폴더를 바꾸면 tshark가 원래 읽던 설정과 키를 읽지 못하기 때문이다. tshark는
    키 파일에 틀린 줄이 하나라도 있으면 통째로 버리므로, 그런 키는 돌려주지 않는다.
    """
    try:
        out = subprocess.run([tshark_path, "-G", "folders"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=15)
    except (subprocess.SubprocessError, OSError):
        return ""
    rows = (line.partition(":") for line in (out.stdout or "").splitlines())
    personal = next((path.strip() for name, _, path in rows if name == "Personal configuration"), "")
    try:
        files = list(Path(personal).iterdir()) if personal else []
    except OSError:  # 없거나 읽을 수 없는 폴더
        return ""
    keys = ""
    for path in files:
        try:
            if path.name == _KEY_FILE:
                keys = path.read_text(encoding="utf-8")
            elif path.is_file():
                shutil.copyfile(path, folder / path.name)
        except (OSError, UnicodeDecodeError):
            continue
    return "" if "Decryption Keys" in (out.stderr or "") else keys


@contextmanager
def wpa_key_env(tshark_path: str, passphrase: str, ssid: str) -> Iterator[Optional[Dict[str, str]]]:
    """키 파일이 든 임시 설정 폴더를 가리키는 환경. 블록이 끝나면 폴더를 지운다."""
    with tempfile.TemporaryDirectory(prefix="pcap-wpa-", ignore_cleanup_errors=True) as name:
        folder = Path(name)  # mkdtemp가 본인만 열 수 있게 만든다
        saved = _copy_personal_settings(tshark_path, folder)
        fd = os.open(folder / _KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(f'"wpa-pwd","{encode_wpa_field(passphrase)}:{encode_wpa_field(ssid)}"\n{saved}')
        yield {**os.environ, "WIRESHARK_CONFIG_DIR": name}
