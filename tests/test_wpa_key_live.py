"""특수문자가 든 Wi-Fi 암호와 SSID로 실제 tshark가 복호화하는지 확인한다.

캡처는 지어낸 주소와 암호로 만든 WPA2 4-way handshake와 암호화된 ICMP 한 프레임이다.
"""
import base64
import shutil
import zlib

import pytest

from analyzer.core.extractor import extract_frames
from analyzer.core.wpa_key import encode_wpa_field

pytestmark = pytest.mark.tshark

PASSPHRASE = 'a"b\\n:c%3a 100%'
SSID = "한글 망: "
CAPTURE = zlib.decompress(base64.b64decode(
    "eNq7cnjTQiYGFgYY+P+fgaEeSGvdtcjm0mViCACyA8AyHGCyAawGBJhAXEYICdfOkMLAIMjA83bqnFc7GhReL59r"
    "pWAgApTmX8OCRDJBzK8zYmLoBerpRTK/AygHNpMJ3fxVq5hB8n1MzAzxTAxdDAJQGxkFCQAGkgHIce+NmRgWA9mL"
    "kR3HCHUcI7ITBVAdV8rEyAU3iVGJACDklOhN7+zDT9lfE7m/i+lem8YRBjHc4RlqysRwFKjnKMHwVEB18nQm4VPw"
    "8GSiNDyVNn5+eDpWUPn0H48M1sC0xwwWVwX27HsmEv/iUcPs5ZIKF3k+la+4YRBbzb2jTYG3JX+tCpeU3o8/XWZK"
    "nSlGUn8a7i1Pr5pQynf+VhXIUwfMsCQSrPFggJ5ImBHxwMRAIZh90v7Zixvbum9ZCnnb/D+0AxLiJVZMDGFA2TBk"
    "xzlic9wESDIGBTyD+SFpfceHq8IWq/s/mGg0gbv438WVjb5N8zkfJ0iJiBhO7PLhOJzAbNAn2fzbFwBJqI8b"
))


def _decrypted(tmp_path, passphrase):
    if shutil.which("tshark") is None:
        pytest.skip("tshark not installed")
    pcap = tmp_path / "wpa.pcap"
    pcap.write_bytes(CAPTURE)
    warnings = []
    frames = extract_frames(str(pcap), wpa_passphrase=passphrase, ssid=SSID, warnings_out=warnings)
    assert frames and not warnings
    return any("10.0.0.2" in (f.ip_src, f.ip_dst) for f in frames)


def test_capture_with_special_characters_is_decrypted(tmp_path):
    assert _decrypted(tmp_path, PASSPHRASE)


def _personal_keys(tmp_path, monkeypatch, text):
    conf = tmp_path / "personal"
    conf.mkdir()
    (conf / "80211_keys").write_text(text, encoding="utf-8")
    monkeypatch.setenv("WIRESHARK_CONFIG_DIR", str(conf))


def test_key_saved_in_wireshark_still_decrypts(tmp_path, monkeypatch):
    _personal_keys(tmp_path, monkeypatch, f'"wpa-pwd","{encode_wpa_field(PASSPHRASE)}:{encode_wpa_field(SSID)}"\n')
    assert _decrypted(tmp_path, "another-key")


def test_broken_key_saved_in_wireshark_does_not_stop_the_given_one(tmp_path, monkeypatch):
    _personal_keys(tmp_path, monkeypatch, '"wpa-pwd","short:net"\n')
    assert _decrypted(tmp_path, PASSPHRASE)


def test_wrong_passphrase_does_not_decrypt(tmp_path):
    assert not _decrypted(tmp_path, PASSPHRASE + "x")
