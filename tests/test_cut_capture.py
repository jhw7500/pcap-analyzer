"""끝까지 읽지 못한 캡처 — 읽은 데까지 분석하고 그 사실을 알린다 (이슈 #101).

예전에는 마지막 패킷 하나만 잘려도 tshark의 종료 코드 때문에 앞의 온전한 프레임까지
모두 버리고 "프레임이 없다"고 알렸다.
"""
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import analyzer.pipeline as pipeline
import config
from ai.prompts import build_review_prompt
from analyzer.core import extractor
from analyzer.core.split_merge import merge_split_captures
from analyzer.web.report import build_report_markdown
from app import app
from tests.test_routes_upload_split import PCAP_MAGIC, _ok_result

CUT = 'tshark: The file "{path}" appears to have been cut short in the middle of a packet.'
DAMAGED = 'tshark: The file "{path}" appears to be damaged or corrupt.'


def _script(path, text):
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)
    return str(path)


def _row(number, epoch, subtype="40"):
    cols = [""] * len(extractor.TSHARK_FIELDS)
    cols[:5] = [str(number), str(epoch), f"Jan  1, 2026 00:00:{number:02d}.000000000 KST", "0", subtype]
    cols[9:12] = ["aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01"]
    return "\t".join(cols)


@pytest.fixture
def fake_tshark(tmp_path, monkeypatch):
    """정해 준 줄을 내보내고 정해 준 코드로 끝나는 tshark."""
    monkeypatch.setattr(extractor, "_filter_unsupported_fields",
                        lambda path: (extractor.TSHARK_FIELDS, [], []))

    def make(rows, code=0, stderr="", tail=""):
        (tmp_path / "rows").write_text("".join(r + "\n" for r in rows) + tail)
        (tmp_path / "err").write_text(stderr)
        return _script(tmp_path / "tshark", f'cat "{tmp_path}/rows"\ncat "{tmp_path}/err" >&2\nexit {code}\n')
    return make


def _extract(tshark):
    warnings = []
    frames = extractor.extract_frames("/tmp/in.pcap", tshark_path=tshark, warnings_out=warnings)
    return [f.number for f in frames], warnings


def test_frames_before_the_cut_are_kept_and_the_extent_is_told(fake_tshark):
    rows = [_row(i, 1000 + i) for i in range(1, 6)]
    numbers, warnings = _extract(fake_tshark(rows, 2, CUT.format(path="/tmp/in.pcap")))

    assert numbers == [1, 2, 3, 4, 5]
    [text] = warnings
    assert "중간에 끊겨" in text and "5프레임" in text and "00:00:05" in text
    assert "/tmp/in.pcap" not in text


@pytest.mark.parametrize("stderr, expected", [
    (DAMAGED.format(path="/tmp/in.pcap"), "중간에서 손상"),
    ('tshark: cannot read "/tmp/in.pcap"', '종료 코드 2: tshark: cannot read "입력 파일"'),
    ("", "종료 코드 2: 사유 없음"),
])
def test_reason_follows_what_tshark_said(fake_tshark, stderr, expected):
    _, [text] = _extract(fake_tshark([_row(1, 1000)], 2, stderr))
    assert expected in text


def test_warning_does_not_repeat_the_wifi_password(tmp_path, fake_tshark):
    """tshark는 비밀번호 길이가 틀리면 받은 인자를 오류 문구에 그대로 적는다."""
    fake_tshark([])
    tshark = _script(tmp_path / "tshark", 'for a; do case "$a" in uat:*) '
                     'echo "tshark: Invalid -o flag \\"$a\\": must be between 8 and 63" >&2;; esac; done\nexit 1\n')
    warnings = []
    extractor.extract_frames("/tmp/in.pcap", wpa_passphrase="s3cret", ssid="net",
                             tshark_path=tshark, warnings_out=warnings)
    [text] = warnings
    assert "must be between 8 and 63" in text and "s3cret" not in text


def test_whole_capture_has_no_warning(fake_tshark):
    assert _extract(fake_tshark([_row(1, 1000), _row(2, 1001)])) == ([1, 2], [])


def test_half_written_last_line_is_not_a_frame(fake_tshark):
    half = _row(3, 1002)[:-20].rstrip("\t")
    numbers, _ = _extract(fake_tshark([_row(1, 1000), _row(2, 1001)], 2, CUT, tail=half))
    assert numbers == [1, 2]


@pytest.mark.parametrize("code", [0, 2])
def test_frames_made_of_garbage_are_dropped(fake_tshark, code):
    """깨진 자리 뒤의 바이트를 패킷으로 읽으면 시각이 1970년이나 먼 미래가 된다.

    깨진 프레임이 더 많아도 802.11로 읽힌 프레임의 시각을 기준으로 가려야 한다.
    """
    good = [_row(i, 1.7e9 + i) for i in range(1, 4)]
    stray = [_row(10 + i, e, subtype="") for i, e in enumerate((0, 0, 0, 0, 86400, 4.2e9))]
    numbers, warnings = _extract(fake_tshark(good + stray, code, CUT if code else ""))

    assert numbers == [1, 2, 3]
    assert "6프레임은 파일 손상" in warnings[-1]
    if code:
        assert "3프레임(" in warnings[0] and "00:00:03" in warnings[0]


def test_alignment_beacons_before_the_cut_are_kept(tmp_path):
    tshark = _script(tmp_path / "tshark", "printf '1000.0\\tap\\t1\\n1001.0\\tap\\t2\\n'\nexit 2\n")
    assert [f.epoch for f in extractor.extract_alignment_beacons("x", tshark_path=tshark)] \
        == [1000.0, 1001.0]


def _run(monkeypatch, tmp_path, tsharks):
    """파일마다 다른 tshark를 쓰게 해 분석 전체를 돌린다."""
    paths = []
    real = extractor.extract_frames
    for i, _ in enumerate(tsharks):
        paths.append(str(tmp_path / f"cap{i}.pcap"))
        Path(paths[-1]).write_bytes(PCAP_MAGIC)
    by_path = dict(zip(paths, tsharks))
    monkeypatch.setattr(pipeline, "extract_frames", lambda path, **kw: real(
        path, **{**kw, "tshark_path": by_path[path]}))
    monkeypatch.setattr(pipeline, "detect_tshark_version", lambda *a, **kw: {"version": "t", "path": "t"})
    monkeypatch.setattr(config, "detect_tshark", lambda: "tshark")
    return pipeline.run_analysis(paths[0], wireless_paths=paths[1:])


def test_warning_reaches_result_report_and_prompt(monkeypatch, tmp_path, fake_tshark):
    result = _run(monkeypatch, tmp_path, [
        fake_tshark([_row(i, 1000 + i) for i in range(1, 6)], 2, CUT)])

    assert result["frame_count"] == 5
    [source] = result["structured"]["sources"]
    assert "5프레임" in source["warnings"][0]
    report = build_report_markdown(result)
    assert "## 입력 파일 경고" in report and "중간에 끊겨" in report
    assert "중간에 끊겨" in build_review_prompt(result["structured"])


def test_reports_without_warnings_are_unchanged(monkeypatch, tmp_path, fake_tshark):
    result = _run(monkeypatch, tmp_path, [fake_tshark([_row(1, 1000)])])
    assert "입력 파일 경고" not in build_report_markdown(result)
    assert "입력 파일 경고" not in build_review_prompt(result["structured"])


def test_reading_failure_is_not_reported_as_no_frames(monkeypatch, tmp_path, fake_tshark):
    result = _run(monkeypatch, tmp_path, [fake_tshark([], 2, CUT)])
    assert "중간에 끊겨" in result["error"] and "중간에 끊겨" in result["error_detail"]

    with patch("routes.upload.run_analysis", return_value=result):
        resp = TestClient(app).post("/api/upload", files=[("file", ("w.pcap", PCAP_MAGIC))])
    assert resp.status_code == 500
    assert "중간에 끊겨" in resp.json()["error"]


@pytest.fixture
def cut_mergecap(tmp_path, monkeypatch):
    """둘째 조각이 끊겨 있다고 알리면서도 0으로 끝나는 mergecap."""
    path = _script(tmp_path / "mergecap", (
        'cp "$3" "$2"\n'
        'echo "mergecap: The file \\"$4\\" appears to have been cut short in the middle of a packet." >&2\n'
    ))
    monkeypatch.setattr(config, "detect_mergecap", lambda: path)
    return path


def test_merge_tells_which_piece_was_cut(tmp_path, cut_mergecap):
    a, b = tmp_path / "a.pcap", tmp_path / "b.pcap"
    a.write_bytes(PCAP_MAGIC)
    b.write_bytes(PCAP_MAGIC)
    ok, text = merge_split_captures([str(a), str(b)], str(tmp_path / "o"), mergecap_path=cut_mergecap)
    assert ok is True
    assert "2개 중 1개" in text and str(b) in text and str(a) not in text


def test_cut_piece_is_shown_under_the_uploaded_name(tmp_path, monkeypatch, cut_mergecap):
    saved = {}
    monkeypatch.setattr(config, "detect_tshark", lambda: "tshark")
    monkeypatch.setattr(config, "ensure_data_dir", lambda: tmp_path)
    monkeypatch.setattr("routes.upload.write_analysis_meta", lambda _id, result: saved.update(result))
    pcap = (PCAP_MAGIC, "application/octet-stream")
    with patch("routes.upload.run_analysis", side_effect=_ok_result):
        resp = TestClient(app).post("/api/upload", files=[
            ("file", ("w1.pcap", *pcap)), ("file", ("w2.pcap", *pcap)),
            ("wired_file", ("e1.pcap", *pcap)), ("wired_file", ("e2.pcap", *pcap)),
        ])
    assert resp.status_code == 200, resp.text
    wireless, wired = saved["structured"]["sources"]
    assert "(w2.pcap)" in wireless["warnings"][0]
    assert "(e2.pcap)" in wired["warnings"][0]
