"""Wi-Fi 암호는 tshark의 실행 인자가 아니라 이 실행만 읽는 파일로 간다."""
import os
import stat
import threading
from pathlib import Path

import pytest

from analyzer.core import extractor, timesync
from analyzer.core.wpa_key import wpa_key_problem

PASSWORD, SSID = "pa:ss%3a!", "my:n%t"
KEY_LINE = '"wpa-pwd","pa%3Ass%253a%21:my%3An%25t"\n'

# 받은 인자와 설정 폴더의 내용을 남기는 가짜 tshark. `-G folders`에는 개인 설정 폴더를 알려 준다.
FAKE = """#!/bin/sh
if [ "$1" = -G ]; then
  printf 'Temp:\\t/tmp\\nPersonal configuration:\\t%s\\n' "{home}"
  {broken}
  exit 0
fi
printf '%s\\n' "$@" > "{seen}/args"
if [ -n "$WIRESHARK_CONFIG_DIR" ]; then
  printf '%s' "$WIRESHARK_CONFIG_DIR" > "{seen}/dir"
  cp -p "$WIRESHARK_CONFIG_DIR"/* "{seen}/conf/"
fi
{then}
"""


@pytest.fixture
def tshark(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "_filter_unsupported_fields", lambda path: (extractor.TSHARK_FIELDS, [], []))
    monkeypatch.delenv("WIRESHARK_CONFIG_DIR", raising=False)
    for name in ("home", "seen/conf"):
        (tmp_path / name).mkdir(parents=True)

    def make(then="exit 0", broken=""):
        path = tmp_path / "tshark"
        path.write_text(FAKE.format(home=tmp_path / "home", seen=tmp_path / "seen", then=then, broken=broken))
        path.chmod(0o755)
        return str(path)

    make.home, make.seen = tmp_path / "home", tmp_path / "seen"
    return make


def _frames(path, **kwargs):
    extractor.extract_frames("in.pcap", wpa_passphrase=PASSWORD, ssid=SSID, tshark_path=path, **kwargs)


def _clock(path):
    timesync.extract_ntp_responses("in.pcap", passphrase=PASSWORD, ssid=SSID, tshark_path=path)


@pytest.mark.parametrize("run", [_frames, _clock])
def test_password_goes_in_a_private_file_and_not_in_the_arguments(tshark, run):
    path, usual = tshark(), os.umask(0)  # 권한을 가려 주는 설정이 없는 서버에서도
    try:
        run(path)
    finally:
        os.umask(usual)
    args = (tshark.seen / "args").read_text()
    assert "wlan.enable_decryption:TRUE" in args
    assert "pa" not in args.replace("in.pcap", "") and "my" not in args
    key = tshark.seen / "conf/80211_keys"
    assert key.read_text() == KEY_LINE
    if os.name == "posix":
        assert stat.S_IMODE(key.stat().st_mode) == 0o600


@pytest.mark.parametrize("run", [_frames, _clock])
@pytest.mark.parametrize("then", ["exit 0", "echo broken >&2; exit 2"])
def test_password_file_is_gone_afterwards(tshark, run, then):
    try:
        run(tshark(then))
    except RuntimeError:
        pass
    assert not Path((tshark.seen / "dir").read_text()).exists()


def test_password_file_is_gone_after_cancelling(tshark):
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    _frames(tshark("exec sleep 20"), cancel_event=cancel)
    assert not Path((tshark.seen / "dir").read_text()).exists()


def test_no_password_means_no_config_folder(tshark):
    extractor.extract_frames("in.pcap", ssid=SSID, tshark_path=tshark())
    assert "enable_decryption" not in (tshark.seen / "args").read_text()
    assert not (tshark.seen / "dir").exists()


def test_personal_settings_and_keys_still_apply(tshark):
    (tshark.home / "preferences").write_text("tcp.relative_sequence_numbers: FALSE\n")
    (tshark.home / "80211_keys").write_text('"wpa-pwd","saved-key:other"')
    (tshark.home / "profiles").mkdir()
    _frames(tshark())
    assert (tshark.seen / "conf/preferences").read_text() == "tcp.relative_sequence_numbers: FALSE\n"
    assert (tshark.seen / "conf/80211_keys").read_text() == KEY_LINE + '"wpa-pwd","saved-key:other"'


def test_broken_personal_keys_do_not_hide_the_given_one(tshark):
    """tshark는 키 파일에 틀린 줄이 하나라도 있으면 파일을 통째로 버린다."""
    (tshark.home / "80211_keys").write_text('"wpa-pwd","short:x"')
    _frames(tshark(broken="""echo "tshark: Error loading table 'WEP and WPA Decryption Keys': too short" >&2"""))
    assert (tshark.seen / "conf/80211_keys").read_text() == KEY_LINE


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root는 잠긴 폴더도 읽는다")
def test_unreadable_personal_settings_do_not_stop_the_analysis(tshark):
    tshark.home.chmod(0)
    try:
        _frames(tshark())
    finally:
        tshark.home.chmod(0o700)
    assert (tshark.seen / "conf/80211_keys").read_text() == KEY_LINE


@pytest.mark.parametrize("password, ssid, word", [
    ("짧음", "net", "63"), ("x" * 7, "net", "63"), ("x" * 64, "net", "63"), ("x" * 8, "s" * 33, "32"),
])
def test_length_tshark_would_refuse_is_told(tshark, password, ssid, word):
    """길이가 틀린 키를 파일로 주면 tshark는 아무 일 없다는 듯 끝난다."""
    warnings = []
    path = tshark()
    extractor.extract_frames("in.pcap", wpa_passphrase=password, ssid=ssid, tshark_path=path, warnings_out=warnings)
    [text] = warnings
    assert "복호화하지 않았다" in text and word in text and password not in text
    assert "enable_decryption" not in (tshark.seen / "args").read_text()
    assert timesync.extract_ntp_responses("in.pcap", passphrase=password, ssid=ssid, tshark_path=path) == ([], [text])


@pytest.mark.parametrize("password, ssid", [
    ("x" * 8, "n"), ("x" * 63, "s" * 32), ("비밀번호", "한글 망"), ("", "net"), ("x", ""),
])
def test_usable_or_missing_key_is_not_a_problem(password, ssid):
    assert wpa_key_problem(password, ssid) == ""
