"""tshark를 실행하여 pcap에서 프레임 데이터를 추출한다."""

import functools
import re
import subprocess
import sys
import tempfile
import threading
import time
import importlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Frame as FrameType
else:
    FrameType = Any

try:
    from .models import Frame
except ImportError:
    Frame = importlib.import_module("models").Frame

TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.time",
    "wlan.fc.retry",
    "wlan.fc.type_subtype",
    "_ws.col.Protocol",
    "frame.len",
    "radiotap.mcs.index",  # 802.11n (HT) MCS — cols[7]
    "radiotap.dbm_antsignal",
    "wlan.ta",
    "wlan.ra",
    "wlan.bssid",
    "ip.src",
    "ip.dst",
    "icmp.type",
    "arp.opcode",
    "tcp.len",
    "tcp.flags",
    "wlan.seq",
    "icmp.seq",
    # PHY별 MCS — 자동차 칩셋(802.11ac/ax)에선 radiotap.mcs.index가 비고 wlan_radio 쪽에 들어감
    "wlan_radio.11n.mcs_index",   # cols[20]
    "wlan_radio.11ac.mcs",        # cols[21]
    "wlan_radio.11be.mcs",        # cols[22]
    "radiotap.he.data_3.data_mcs",  # cols[23] — 802.11ax (HE) MCS
    "wlan_radio.data_rate",       # cols[24] — Mbps (legacy 폴백 표시용)
    "icmp.ident",                 # cols[25] — ICMP echo identifier (흐름 분리용)
    "wlan.fixed.reason_code",     # cols[26] — Deauth/Disassoc 사유 코드 (디버그 증거용)
    "wlan.fixed.current_ap",      # cols[27] — Reassoc Request의 직전 연결 AP (로밍 전 AP)
    "radiotap.channel.freq",      # cols[28] — 채널 주파수 MHz (채널/밴드 판별용)
    "wlan_rsna_eapol.keydes.msgnr",  # cols[29] — EAPOL 4-way 메시지 번호 1~4
    "wlan.fixed.timestamp",       # cols[30] — 비콘 TSF(µs). 캡처 간 시계 오프셋 추정 (merge.py)
    # NSS(공간 스트림 수) — PHY별로 필드가 다르고, 11n(HT)은 전용 필드가 아예 없어
    # MCS 인덱스에서 파생한다(Frame.nss_int). 미지원 tshark에선
    # _filter_unsupported_fields가 자동 제외하고 빈 컬럼으로 패딩한다.
    "wlan_radio.11ac.nss",        # cols[31] — 802.11ac (VHT)
    "radiotap.he.data_6.nsts",    # cols[32] — 802.11ax (HE). "0x0002" 형태 hex
    "wlan_radio.11be.nsts",       # cols[33] — 802.11be (EHT)
    "ip.proto",                   # cols[34] — A-MSDU로 묶인 IP 패킷의 순서(ping 주소 판별용)
]


def _cleanup_stderr_file(stderr_file) -> None:
    """tshark stderr 캡처용 임시 파일 정리."""
    try:
        stderr_file.close()
    except Exception:
        pass
    try:
        Path(stderr_file.name).unlink(missing_ok=True)
    except Exception:
        pass


_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")


def detect_tshark_version(tshark_path: str = "tshark") -> Dict[str, str]:
    """tshark --version 출력에서 버전 정보를 추출.

    감지 실패 시 version="unknown"으로 반환. 예외를 던지지 않는다.

    Windows에서 OS default encoding(cp949 등)으로 디코드 시 UTF-8 multi-byte 실패 방지를 위해
    encoding="utf-8", errors="replace" 명시.
    """
    try:
        result = subprocess.run(
            [tshark_path or "tshark", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        first_line = (result.stdout or "").split("\n", 1)[0].strip()
        match = _VERSION_RE.search(first_line)
        return {
            "path": tshark_path or "",
            "version": match.group(1) if match else "unknown",
            "raw": first_line,
        }
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError, ValueError):
        return {"path": tshark_path or "", "version": "unknown", "raw": ""}


def _normalize_retry(value: str) -> bool:
    first = value.split(",")[0].strip().lower()
    return first in {"1", "true", "yes"}


def _normalize_subtype(value: str) -> str:
    first = value.split(",")[0].strip()
    if not first:
        return ""
    try:
        if first.lower().startswith("0x"):
            return str(int(first, 16))
        return str(int(first))
    except ValueError:
        return first


@functools.lru_cache(maxsize=8)
def _get_supported_fields(tshark_path: str) -> frozenset:
    """tshark가 인식하는 필드 이름 집합. (tshark -G fields 출력 파싱, lru_cache로 1회 호출)

    Windows에서 OS default encoding(cp949 등)으로 디코드 시 UTF-8 multi-byte 실패 방지를 위해
    encoding="utf-8", errors="replace" 명시.
    """
    try:
        result = subprocess.run(
            [tshark_path, "-G", "fields"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (subprocess.SubprocessError, OSError):
        return frozenset()
    if result.returncode != 0 or not result.stdout:
        return frozenset()
    # 'F\t<display_name>\t<field_name>\t...' 형식
    names = set()
    for line in result.stdout.splitlines():
        if line.startswith("F\t"):
            parts = line.split("\t")
            if len(parts) >= 3:
                names.add(parts[2])
    return frozenset(names)


# tshark column-alias 필드들은 -G fields 출력에 enumerate 안 되지만
# column resolver가 항상 처리. capability check에서 자동 supported 처리.
_COLUMN_ALIAS_PREFIX = "_ws.col."


def _filter_unsupported_fields(tshark_path: str) -> tuple:
    """TSHARK_FIELDS를 호스트 tshark가 지원하는 것만 추려서 반환.

    Returns (used_fields, dropped_fields, dropped_indices). dropped_indices는
    원본 TSHARK_FIELDS에서의 인덱스 위치(extract_frames가 빈 컬럼 padding에 사용).
    capability detection 실패(empty supported set) 시에는 원본 그대로 반환.
    _ws.col.* 같은 column alias 필드는 -G fields에 enumerate 안 되지만 항상 동작 → 자동 통과.
    """
    supported = _get_supported_fields(tshark_path)
    if not supported:
        return list(TSHARK_FIELDS), [], []

    def _is_supported(field: str) -> bool:
        return field in supported or field.startswith(_COLUMN_ALIAS_PREFIX)

    used = [f for f in TSHARK_FIELDS if _is_supported(f)]
    dropped = [f for f in TSHARK_FIELDS if not _is_supported(f)]
    dropped_indices = [TSHARK_FIELDS.index(f) for f in dropped]
    return used, dropped, dropped_indices


def encode_wpa_field(value: str) -> str:
    """tshark `uat:80211_keys` 의 `wpa-pwd` 레코드에 넣을 수 있게 가공한다.

    이 필드는 tshark 가 **퍼센트 디코딩**한 뒤 `passphrase:ssid` 로 쪼갠다. 실측한
    tshark 동작(4.x):

    - `:` 를 그냥 넣으면 `Only one ':' is allowed …` 로 거부된다 → `%3a` 로 인코딩
    - `%` 를 그냥 넣으면 디코딩되어 **조용히 다른 키**가 된다 → `%25` 로 인코딩
      (tshark 도 `use "%25" for a literal "%"` 라고 안내한다)
    - `"` 는 UAT 파서가 레코드 경계로 읽어 깨진다. `""` 이중화도 실패해서
      빠져나갈 방법이 없다 → ValueError 로 거부한다
    - `\\` 와 `,` 는 그대로 통과한다

    순서가 중요하다 — `%` 를 먼저 바꿔야 `%3a` 의 `%` 가 다시 인코딩되지 않는다.
    """
    if '"' in value:
        raise ValueError(
            'SSID/passphrase 에 " 가 있으면 tshark 에 넘길 수 없다 '
            "(UAT 파서가 레코드 경계로 읽고, 이중화 이스케이프도 통하지 않는다)"
        )
    return value.replace("%", "%25").replace(":", "%3a")


def build_tshark_cmd(
    pcap_path: str,
    wpa_passphrase: str = "",
    ssid: str = "",
    time_start: str = "",
    time_end: str = "",
    mac_filter: str = "",
    ip_filter: str = "",
    tshark_path: str = "tshark",
    fields: Optional[List[str]] = None,
) -> List[str]:
    cmd = [tshark_path or "tshark", "-r", pcap_path, "-T", "fields"]
    field_list = fields if fields is not None else TSHARK_FIELDS
    for field in field_list:
        cmd.extend(["-e", field])

    if wpa_passphrase and ssid:
        wpa_key = f"{encode_wpa_field(wpa_passphrase)}:{encode_wpa_field(ssid)}"
        cmd.extend(
            [
                "-o",
                "wlan.enable_decryption:TRUE",
                "-o",
                f'uat:80211_keys:"wpa-pwd","{wpa_key}"',
            ]
        )

    filters: List[str] = []
    if time_start:
        filters.append(f'frame.time >= "{time_start}"')
    if time_end:
        filters.append(f'frame.time < "{time_end}"')
    if mac_filter:
        # wlan.addr는 TA/RA 모두 매칭
        mac_parts = [f"wlan.addr == {m.strip()}" for m in mac_filter.split(",")]
        filters.append(f"({' || '.join(mac_parts)})")
    if ip_filter:
        ip_parts = [f"ip.addr == {ip.strip()}" for ip in ip_filter.split(",")]
        filters.append(f"({' || '.join(ip_parts)})")
    if filters:
        cmd.extend(["-Y", " && ".join(filters)])

    return cmd


def parse_tsv_line(line: str) -> Optional[FrameType]:
    cols = line.strip().split("\t")
    expected = len(TSHARK_FIELDS)
    if len(cols) < 7:
        return None
    while len(cols) < expected:
        cols.append("")

    try:
        # MCS: HT > VHT(11ac) > 11be > HE(11ax) 순으로 첫 non-empty.
        # 출처별 PHY 모드도 함께 추적해 device_stats의 mcs_by_phy 분리에 사용.
        ht_val = cols[7] or (cols[20] if len(cols) > 20 else "")
        vht_val = cols[21] if len(cols) > 21 else ""
        eht_val = cols[22] if len(cols) > 22 else ""
        he_val = cols[23] if len(cols) > 23 else ""
        if ht_val:
            mcs_val, mcs_phy = ht_val, "HT"
        elif vht_val:
            mcs_val, mcs_phy = vht_val, "VHT"
        elif eht_val:
            mcs_val, mcs_phy = eht_val, "EHT"
        elif he_val:
            mcs_val, mcs_phy = he_val, "HE"
        else:
            mcs_val, mcs_phy = "", "Legacy"
        # NSS는 MCS를 채택한 PHY의 컬럼에서만 읽는다 — 다른 PHY 컬럼을 섞어 읽으면
        # (예: HE 프레임인데 11ac.nss) 서로 다른 PPDU 해석을 합치는 셈이 된다.
        # HT는 필드가 없어 빈 값으로 두고 Frame.nss_int가 MCS에서 파생한다.
        nss_val = ""
        if mcs_phy == "VHT":
            nss_val = cols[31] if len(cols) > 31 else ""
        elif mcs_phy == "EHT":
            nss_val = cols[33] if len(cols) > 33 else ""
        elif mcs_phy == "HE":
            nss_val = cols[32] if len(cols) > 32 else ""
        data_rate = cols[24] if len(cols) > 24 else ""
        return Frame(
            number=int(cols[0]),
            epoch=float(cols[1]),
            timestamp=cols[2],
            retry=_normalize_retry(cols[3]),
            subtype=_normalize_subtype(cols[4]),
            protocol=cols[5],
            length=int(cols[6]) if cols[6] else 0,
            mcs=mcs_val,
            rssi=cols[8],
            ta=cols[9],
            ra=cols[10],
            bssid=cols[11],
            ip_src=cols[12],
            ip_dst=cols[13],
            icmp_type=cols[14],
            arp_opcode=cols[15],
            tcp_len=cols[16],
            tcp_flags=cols[17],
            seq=cols[18] if len(cols) > 18 else "",
            icmp_seq=cols[19] if len(cols) > 19 else "",
            mcs_phy=mcs_phy,
            nss=nss_val,
            data_rate=data_rate,
            icmp_ident=cols[25] if len(cols) > 25 else "",
            reason_code=cols[26] if len(cols) > 26 else "",
            current_ap=cols[27] if len(cols) > 27 else "",
            channel_freq=cols[28] if len(cols) > 28 else "",
            eapol_msgnr=cols[29] if len(cols) > 29 else "",
            tsf=cols[30] if len(cols) > 30 else "",
            ip_proto=cols[34] if len(cols) > 34 else "",
        )
    except (ValueError, IndexError):
        return None


#: 이보다 길게 이어진 캡처는 없다고 본다. 시각이 나머지와 이만큼 떨어진 프레임은
#: 캡처가 아니라 파일 손상에서 나온 것이다(1970년이나 수십 년 뒤로 찍힌다).
_MAX_CAPTURE_SPAN_SEC = 30 * 86400


def _drop_stray_frames(frames: List[FrameType]) -> List[FrameType]:
    """파일 손상이 만든 프레임을 뺀다.

    기록이 중간에서 깨지면 tshark는 아무 바이트나 패킷으로 읽고 계속 내보낸다.
    그대로 두면 캡처 길이가 수십 년이 되어 시간축을 쓰는 결과가 모두 틀어진다.
    깨진 프레임이 더 많을 수도 있으므로 기준 시각은 802.11로 읽힌 프레임에서 잡는다.
    """
    if not frames:
        return frames
    epochs = [f.epoch for f in frames]
    if max(epochs) - min(epochs) <= _MAX_CAPTURE_SPAN_SEC:
        return frames
    good = sorted(f.epoch for f in frames if f.subtype) or sorted(epochs)
    middle = good[len(good) // 2]
    return [f for f in frames if abs(f.epoch - middle) <= _MAX_CAPTURE_SPAN_SEC]


def hide_wpa_key(text: str, cmd: List[str]) -> str:
    """tshark는 WPA 설정이 틀리면 받은 인자를 그대로 되풀이한다 — 비밀번호를 가린다."""
    for arg in cmd:
        if arg.startswith("uat:80211_keys:"):
            text = text.replace(arg, 'uat:80211_keys:"wpa-pwd","****"')
    return text


def _partial_read_warnings(
    frames: List[FrameType], stray: int, returncode: int, stderr: str, pcap_path: str,
) -> List[str]:
    """끝까지 읽지 못한 캡처에 대해 어디까지 읽었고 왜 멈췄는지를 적는다."""
    out = []
    if returncode != 0:
        if "cut short" in stderr:
            reason = "캡처 기록이 중간에 끊겨 있다"
        elif "damaged or corrupt" in stderr:
            reason = "캡처 파일이 중간에서 손상돼 있다"
        else:
            last = (stderr.strip().splitlines() or ["사유 없음"])[-1]
            last = last.replace(pcap_path, "입력 파일")[:200]
            reason = f"tshark가 오류로 끝났다(종료 코드 {returncode}: {last})"
        if frames:
            until = max(frames, key=lambda f: f.epoch).time_short
            out.append(
                f"{reason}. 읽은 {len(frames):,}프레임({until}까지)만 분석했고, "
                "그 뒤의 내용은 결과에 없다"
            )
        else:
            out.append(f"{reason}. 읽은 프레임이 없다")
    if stray:
        out.append(
            f"시각이 나머지와 30일 넘게 떨어진 {stray:,}프레임은 파일 손상으로 보고 뺐다"
        )
    return out


def extract_alignment_beacons(
    pcap_path: str,
    tshark_path: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> List[FrameType]:
    """비콘(subtype=8)만 **내용 필터 없이** 최소 필드로 뽑아 다중 무선 시계
    정렬 증거로 쓴다.

    pipeline.py의 본 추출(extract_frames)은 mac_filter/ip_filter를 그대로
    받는데, STA mac_filter는 비콘에 STA 주소가 없어서, ip_filter는 비콘에
    IP가 없어서 매칭되지 않아 비콘이 통째로 사라질 수 있다 — 그러면 merge.py의
    TSF 정렬 증거가 없어져 ±5초 seq 폴백도 큰 스큐(실측 183초)엔 무력해진다
    (PR #23 리뷰 2라운드 Finding A). 이 함수는 그 필터들을 아예 걸지 않고
    `wlan.fc.type_subtype==8` 하나만으로 비콘 전량을 뽑아
    merge_captures(alignment_sources=...)의 오프셋 추정 전용 입력으로 쓴다 —
    본 파이프라인이 쓰는 프레임 집합과는 완전히 별개다.

    extract_frames의 스트리밍·취소·stderr 캡처 패턴을 재사용하되 필드를
    3개(epoch·bssid·tsf)로 최소화한 간략 버전이다. 실패해도 예외를 던지지 않고
    stderr에 경고를 남긴다 — tshark가 없으면 빈 리스트를, 중간에 멈췄으면 그때까지
    읽은 비콘을 반환한다. 정렬 증거 부재는 merge.py의 기존 "오프셋 추정 실패" 경고
    경로(estimate_offset의 method="none")가 그대로 처리한다.
    """
    resolved_path = tshark_path or "tshark"
    cmd = [
        resolved_path, "-r", pcap_path, "-T", "fields",
        "-e", "frame.time_epoch", "-e", "wlan.bssid", "-e", "wlan.fixed.timestamp",
        "-Y", "wlan.fc.type_subtype==8",
    ]

    stderr_file = tempfile.NamedTemporaryFile(
        mode="w+", suffix=".tshark-align-stderr", delete=False, encoding="utf-8"
    )
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=stderr_file, text=True,
            bufsize=1, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        print(f"[WARN] 정렬 증거(비콘) 추출 실패({pcap_path}): {exc}", file=sys.stderr)
        _cleanup_stderr_file(stderr_file)
        return []

    cancelled = [False]

    def _cancel_watcher():
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled[0] = True
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                try:
                    if proc.stdout is not None:
                        proc.stdout.close()
                except Exception:
                    pass
                return
            time.sleep(0.05)

    watcher: Optional[threading.Thread] = None
    if cancel_event is not None:
        watcher = threading.Thread(target=_cancel_watcher, daemon=True)
        watcher.start()

    frames: List[FrameType] = []
    stdout = proc.stdout
    if stdout is not None:
        try:
            for i, line in enumerate(stdout):
                if cancel_event is not None and cancel_event.is_set():
                    break
                cols = line.rstrip("\n").split("\t")
                if len(cols) < 3:
                    continue
                epoch_s, bssid, tsf = cols[0].strip(), cols[1].strip(), cols[2].strip()
                if not epoch_s or not bssid or not tsf:
                    continue
                try:
                    epoch = float(epoch_s)
                except ValueError:
                    continue
                frames.append(Frame(
                    number=i + 1, epoch=epoch, timestamp="", retry=False, subtype="8",
                    protocol="", length=0, mcs="", rssi="", ta="", ra="",
                    ip_src="", ip_dst="", icmp_type="", arp_opcode="", tcp_len="",
                    tcp_flags="", seq="", bssid=bssid, tsf=tsf,
                ))
        except (ValueError, OSError):
            # stdout 강제 close 시 발생 가능 — 무시하고 정상 종료 흐름으로
            pass

    _ = proc.wait()
    if watcher is not None:
        watcher.join(timeout=1)

    if cancelled[0]:
        _cleanup_stderr_file(stderr_file)
        return []

    if proc.returncode != 0:
        stderr_content = ""
        try:
            stderr_file.flush()
            stderr_file.seek(0)
            stderr_content = stderr_file.read()
        except (OSError, ValueError):
            pass
        print(
            f"[WARN] 정렬 증거(비콘)를 끝까지 읽지 못함({pcap_path}, exit {proc.returncode}, "
            f"{len(frames)}개까지): {stderr_content.strip()[:500]}",
            file=sys.stderr,
        )

    _cleanup_stderr_file(stderr_file)
    return _drop_stray_frames(frames)


def extract_frames(
    pcap_path: str,
    wpa_passphrase: str = "",
    ssid: str = "",
    time_start: str = "",
    time_end: str = "",
    mac_filter: str = "",
    ip_filter: str = "",
    tshark_path: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: "Optional[Callable[[int], None]]" = None,
    warnings_out: Optional[List[str]] = None,
) -> List[FrameType]:
    """캡처의 프레임을 읽는다.

    tshark가 오류로 끝나도 그때까지 읽은 프레임은 돌려준다. 기록 중에 끊긴 캡처는
    마지막 패킷만 잘려 있고 그 앞은 온전하다. 다 읽지 못했다는 사실과 이유는
    ``warnings_out``에 사용자에게 보일 문장으로 넣는다.
    """
    resolved_path = tshark_path or "tshark"
    used_fields, dropped_fields, dropped_indices = _filter_unsupported_fields(resolved_path)
    if dropped_fields:
        print(
            f"[WARN] tshark({resolved_path})에 미지원 필드 자동 제외: {dropped_fields}",
            file=sys.stderr,
        )
    cmd = build_tshark_cmd(
        pcap_path,
        wpa_passphrase,
        ssid,
        time_start,
        time_end,
        mac_filter,
        ip_filter,
        tshark_path=resolved_path,
        fields=used_fields,
    )

    # 스트리밍 방식: stdout을 한 줄씩 읽어 메모리 사용량을 최소화한다.
    # stderr는 임시 파일로 캡처 — 실패 시 진짜 원인 surface (PIPE는 large stderr에서 deadlock 위험)
    stderr_file = tempfile.NamedTemporaryFile(
        mode="w+", suffix=".tshark-stderr", delete=False, encoding="utf-8"
    )
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=stderr_file,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace",
    )

    # 취소 신호가 들어오면 tshark 프로세스를 즉시 종료하는 watcher 스레드
    cancelled = [False]

    def _cancel_watcher():
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled[0] = True
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                # stdout 강제 close → main loop의 readline이 즉시 EOF
                try:
                    if proc.stdout is not None:
                        proc.stdout.close()
                except Exception:
                    pass
                return
            time.sleep(0.05)

    watcher: Optional[threading.Thread] = None
    if cancel_event is not None:
        watcher = threading.Thread(target=_cancel_watcher, daemon=True)
        watcher.start()

    frames: List[FrameType] = []
    count = 0
    log_interval = 500000
    progress_interval = 5000  # progress_cb 호출 간격 (frame count 기반)

    # 시간 기반 ticker — 프레임 콜백 사이 공백을 메워 UI가 멈춰 보이지 않게
    ticker_stop = threading.Event()
    ticker_thread: Optional[threading.Thread] = None

    def _progress_ticker():
        while not ticker_stop.is_set():
            if progress_cb is not None:
                try:
                    progress_cb(count)
                except Exception:
                    pass
            if ticker_stop.wait(1.5):
                return

    if progress_cb is not None:
        ticker_thread = threading.Thread(target=_progress_ticker, daemon=True)
        ticker_thread.start()

    stdout = proc.stdout
    if stdout is None:
        ticker_stop.set()
        _cleanup_stderr_file(stderr_file)
        return []

    # 미지원 필드 인덱스(오름차순) — line 분할 후 그 위치에 빈 컬럼 insert
    sorted_dropped = sorted(dropped_indices)

    try:
        for line in stdout:
            if cancel_event is not None and cancel_event.is_set():
                break
            if not line.endswith("\n"):
                break  # tshark가 쓰다 만 마지막 줄 — 값이 잘려 있다
            if sorted_dropped:
                cols = line.rstrip("\n").split("\t")
                for idx in sorted_dropped:
                    if idx <= len(cols):
                        cols.insert(idx, "")
                line = "\t".join(cols) + "\n"
            frame = parse_tsv_line(line)
            if frame is not None:
                frames.append(frame)
                count += 1
                if count % log_interval == 0:
                    print(f"  -> {count:,}프레임 처리 중...", file=sys.stderr)
                if progress_cb is not None and count % progress_interval == 0:
                    try:
                        progress_cb(count)
                    except Exception:
                        pass
    except (ValueError, OSError):
        # stdout 강제 close 시 발생 가능 — 무시하고 정상 종료 흐름으로
        pass

    ticker_stop.set()
    if ticker_thread is not None:
        ticker_thread.join(timeout=1)

    _ = proc.wait()
    if watcher is not None:
        watcher.join(timeout=1)

    if cancelled[0]:
        _cleanup_stderr_file(stderr_file)
        return []

    stderr_content = ""
    if proc.returncode != 0:
        try:
            stderr_file.flush()
            stderr_file.seek(0)
            stderr_content = hide_wpa_key(stderr_file.read(), cmd)
        except (OSError, ValueError):
            pass
        print(
            f"[ERROR] tshark 실행 실패 (exit code: {proc.returncode})",
            file=sys.stderr,
        )
        if stderr_content.strip():
            print("[ERROR] tshark stderr:", file=sys.stderr)
            for line in stderr_content.splitlines()[-30:]:
                print(f"  {line}", file=sys.stderr)
        else:
            print("[ERROR] tshark stderr (empty)", file=sys.stderr)
        print(f"[ERROR] 호출 명령: {hide_wpa_key(' '.join(cmd), cmd)}", file=sys.stderr)

    _cleanup_stderr_file(stderr_file)
    kept = _drop_stray_frames(frames)
    if warnings_out is not None:
        warnings_out.extend(_partial_read_warnings(
            kept, len(frames) - len(kept), proc.returncode, stderr_content, pcap_path))
    return kept
