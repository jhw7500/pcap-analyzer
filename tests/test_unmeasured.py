"""재지 못한 항목을 정상이라고 말하지 않는다 (이슈 #101).

예전에는 데이터가 한 프레임도 없는 캡처가 건강도 100점 "양호"로 나왔고, 한 장치가 완전히
불통이어도 "모든 Request에 Reply 수신"이라고 적었다.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import analyzer.pipeline as pipeline
import config
from ai.prompts import build_review_prompt
from analyzer.core.models import AnalysisSection
from analyzer.core.modules import (
    diagnosis, overview, per_second, ping_loss, ping_rtt, retry_burst, roaming_impact,
    signal_quality,
)
from analyzer.core.ping_matching import build_ping_matches
from analyzer.web.report import build_report_markdown
from tests.conftest import AP1, SAMPLE_ROLES, STA1, STA2, make_frame

BROADCAST = "ff:ff:ff:ff:ff:ff"
ROOT = Path(__file__).resolve().parents[1]


def _numbered(frames):
    frames = sorted(frames, key=lambda f: f.epoch)
    for i, f in enumerate(frames, 1):
        f.number = i
    return frames


def _beacons(n=20):
    return [make_frame(epoch=1000.0 + i, subtype="8", ta=AP1, ra=BROADCAST, mcs="") for i in range(n)]


def _data(sta=STA1, n=40, **kw):
    return [make_frame(epoch=1000.2 + i / 2, ta=sta if i % 2 else AP1, ra=AP1 if i % 2 else sta,
                       retry=i % 10 == 0, **kw) for i in range(n)]


def _pings(sta, host, ident, *, request=True, reply=True, seqs=range(1, 11)):
    frames = []
    for s in seqs:
        common = {"icmp_seq": str(s), "icmp_ident": ident}
        if request:
            frames.append(make_frame(epoch=1000.1 + s, ta=AP1, ra=sta, icmp_type="8",
                                     ip_src="10.0.0.1", ip_dst=host, **common))
        if reply:
            frames.append(make_frame(epoch=1000.11 + s, ta=sta, ra=AP1, icmp_type="0",
                                     ip_src=host, ip_dst="10.0.0.1", **common))
    return frames


def _analyze(monkeypatch, frames, **kw):
    frames = _numbered(frames)
    monkeypatch.setattr(pipeline, "extract_frames", lambda *a, **k: frames)
    monkeypatch.setattr(pipeline, "detect_tshark_version", lambda *a, **k: {"version": "t", "path": "t"})
    monkeypatch.setattr(config, "detect_tshark", lambda: "tshark")
    monkeypatch.setattr(os.path, "getsize", lambda *a, **k: 1)
    result = pipeline.run_analysis("/tmp/x.pcap", **kw)
    return result, result["structured"]["diagnosis"], build_report_markdown(result)


def _text(result):
    return "\n".join(line for s in result["text_sections"] for line in [s["summary"], *s["lines"]])


def test_capture_without_data_has_no_score(monkeypatch):
    result, diag, report = _analyze(monkeypatch, _beacons())

    assert diag["component_scores"] == {"retry": None, "loss": None, "roaming": None}
    assert diag["health"] == {
        "score": None, "grade": "측정 불가", "color": "gray", "measured": 0, "total": 3}
    assert "**건강도 측정 불가** — 판단할 수 있는 항목이 없음" in report
    assert "- 전체: 측정 불가" in report and "전체 Retry 측정 불가" in report
    for text in (_text(result), report):
        assert "문제 없음" not in text and "Reply 수신" not in text and not re.search(r"\b0\.0%", text)
    prompt = build_review_prompt(result["structured"])
    assert "score=측정불가" in prompt and "retry_pct=측정불가" in prompt
    assert "전체 Retry율: 측정 불가" in prompt


def test_score_says_how_many_items_it_rests_on(monkeypatch):
    _, diag, report = _analyze(monkeypatch, _beacons() + _data())
    assert diag["component_scores"]["loss"] is None and diag["health"]["measured"] == 2
    assert "(3개 항목 중 2개로 계산)" in report and "측정한 항목에서는 중대 문제 없음" in report

    _, diag, report = _analyze(
        monkeypatch, _beacons() + _data() + _pings(STA1, "10.0.0.2", "1"))
    assert diag["health"]["measured"] == 3
    assert "개로 계산" not in report and "— 중대 문제 없음" in report
    assert diag["summary"]["loss_unanswered"] == 0 and "일부 측정 불가" not in report


@pytest.mark.parametrize("beacons, kw, score", [
    (True, {}, 100),                          # 볼 수 있는 캡처에서 로밍이 없었다
    (False, {}, None),                        # 관리 프레임을 저장하지 않은 캡처
    (False, {"mac_filter": STA1}, 100),       # 그 장치의 로밍 프레임은 필터를 통과한다
    (True, {"ip_filter": "10.0.0.2"}, None),  # IP 필터는 관리 프레임을 모두 지운다
    (False, {"mac_filter": STA1, "ip_filter": "10.0.0.2"}, None),
])
def test_no_roaming_is_good_only_when_it_could_be_seen(monkeypatch, beacons, kw, score):
    frames = _data() + (_beacons() if beacons else [])
    _, diag, _ = _analyze(monkeypatch, frames, **kw)
    assert diag["component_scores"]["roaming"] == score
    assert {d["scores"]["roaming"] for d in diag["sta_diags"]} == {score}


def test_station_score_leaves_out_what_was_not_measured(monkeypatch):
    _, diag, report = _analyze(monkeypatch, _beacons() + _data(rssi=""))
    [sta] = diag["sta_diags"]
    assert sta["scores"]["rssi"] is None
    # 재시도 10%(75점)와 로밍 100점만으로 낸다. RSSI를 100점으로 치면 91점이 된다.
    assert sta["score"] == round((sta["scores"]["retry"] * 0.35 + 100 * 0.3) / 0.65)
    assert "RSSI 측정 불가" in report


def test_station_without_any_measurement_has_no_score(monkeypatch):
    """방송 데이터만 잡힌 장치 — ACK를 받지 않는 프레임이라 재시도를 잴 수 없다."""
    shouts = [make_frame(epoch=1000.5 + i, ta=STA2, ra=BROADCAST, rssi="") for i in range(5)]
    _, diag, report = _analyze(monkeypatch, _data() + shouts, ip_filter="10.0.0.2")
    sta = next(d for d in diag["sta_diags"] if d["mac"] == STA2)
    assert set(sta["scores"].values()) == {None} and sta["score"] is None
    section = report[report.index(f"`{STA2}`\n- 점수"):][:300]
    assert "- 점수: 측정 불가" in section and "Retry 측정 불가" in section


class TestUnansweredPing:
    """응답이 한 번도 잡히지 않은 흐름은 불통인지 캡처 누락인지 가릴 수 없다."""

    def test_dead_station_is_reported_beside_a_healthy_one(self, monkeypatch):
        frames = _beacons() + _pings(STA1, "10.0.0.2", "1") + _pings(STA2, "10.0.0.3", "2", reply=False)
        result, diag, report = _analyze(monkeypatch, frames)
        stats = result["structured"]["ping"]["stats"]

        assert (stats["loss_pct"], stats["loss_base"], stats["unanswered_requests"]) == (0, 10, 10)
        assert "모든 Request에 Reply 수신" not in _text(result)
        assert "흐름의 요청 10건은 뺐다" in _text(result)
        assert "흐름의 요청 10건(손실률에서 제외)" in report
        assert diag["summary"]["loss_unanswered"] == 10
        assert "측정한 항목에서는 중대 문제 없음" in report
        assert "- 일부 측정 불가: Ping Loss (응답이 한 번도 잡히지 않은 흐름의 요청 10건 제외)" in report
        assert "흐름의 요청 10건은" in build_review_prompt(result["structured"])

    def test_answered_flows_alone_set_the_rate(self):
        lossy = [f for f in _pings(STA1, "10.0.0.2", "1") if (f.icmp_type, f.icmp_seq) != ("0", "4")]
        both = lossy + _pings(STA2, "10.0.0.3", "2", reply=False, seqs=[*range(1, 50), 60])
        alone = build_ping_matches(_numbered(lossy), {})["stats"]
        ping = build_ping_matches(_numbered(both), {})
        mixed = ping["stats"]

        assert alone["loss_pct"] == mixed["loss_pct"] == 10.0
        assert alone["timeout_pct"] == mixed["timeout_pct"] == 10.0
        assert mixed["loss_count"] == 1 and mixed["seq_gap_losses"] == 10
        # 목록에도 잃은 1건만 있다 — 연속 구간, 초당 손실률, AI 요약이 모두 이 목록을 센다.
        assert [x["status"] for x in ping["full_list"] if x["status"] != "matched"] == ["loss"]

    @pytest.mark.parametrize("side", ["request", "reply"])
    def test_one_way_capture_is_not_called_lossless(self, monkeypatch, side):
        pings = _pings(STA1, "10.0.0.2", "1", seqs=[1, 2, 5, 6], **{
            "request": side == "request", "reply": side == "reply"})
        result, diag, report = _analyze(monkeypatch, _beacons() + _data() + pings)
        stats = result["structured"]["ping"]["stats"]

        assert stats["loss_pct"] is None and stats["timeout_pct"] is None
        assert diag["component_scores"]["loss"] is None
        assert diag["summary"]["loss_unmeasured"] == "one_way"
        assert not [i for i in diag["issues"] if i["category"] == "Ping"]
        assert "한쪽만 잡힘" in report and "ICMP 트래픽 없음" not in report
        # 빈 번호(3, 4)를 손실이라고 부르는 곳이 없다 — 목록, 연속 구간, 초당 손실률, 로밍 영향.
        ping = result["structured"]["ping"]
        assert (ping["full_list"], ping["loss_streaks"], ping["timeline"]) == ([], [], [])
        assert "unseen" not in ping
        assert "중간에 잡히지 않은 번호 2건" in _text(result)
        prompt = build_review_prompt(result["structured"])
        assert "짝이 맞는 것이 없어" in prompt and "loss 0" not in prompt

    def test_reason_when_there_is_no_ping(self, monkeypatch):
        _, diag, report = _analyze(monkeypatch, _beacons() + _data())
        assert diag["summary"]["loss_unmeasured"] == "no_ping"
        assert "ICMP 트래픽 없음" in report and "한쪽만" not in report


def _line(section: AnalysisSection, word):
    return next(line for line in section.lines if word in line)


class TestTextSections:
    def test_ping_loss(self):
        answered = ping_loss.analyze(_pings(STA1, "10.0.0.2", "1"), SAMPLE_ROLES)
        assert answered.lines == ["응답 없는 ping 없음 — 모든 Request에 Reply 수신"]
        one_way = ping_loss.analyze(_pings(STA1, "10.0.0.2", "1", reply=False), SAMPLE_ROLES)
        assert "측정 불가" in one_way.lines[0] and "요청 10건, 응답 0건" in one_way.lines[0]
        assert ping_loss.analyze(_data(), SAMPLE_ROLES).lines == ["손실 측정 불가 — ICMP ping 프레임 없음"]

    def test_ping_loss_keeps_the_note_when_there_are_losses(self):
        lossy = [f for f in _pings(STA1, "10.0.0.2", "1") if (f.icmp_type, f.icmp_seq) != ("0", "4")]
        section = ping_loss.analyze(
            _numbered(lossy + _pings(STA2, "10.0.0.3", "2", reply=False)), SAMPLE_ROLES)
        assert section.lines[0] == "응답 없는 ICMP Request: 1건"
        assert "요청 10건은 뺐다" in section.lines[1]

    def test_ping_rtt(self):
        section = ping_rtt.analyze(_pings(STA1, "10.0.0.2", "1", reply=False), SAMPLE_ROLES)
        assert "RTT 측정 불가" in section.lines[0] and section.summary == "ping RTT 측정 불가"
        assert ping_rtt.analyze(_data(), SAMPLE_ROLES).lines == ["ICMP ping 프레임 없음"]

    def test_retry_rate(self):
        assert "측정 불가" in _line(overview.analyze(_beacons(), {}), "Retry 프레임")
        assert "측정 불가" not in _line(overview.analyze(_data(), {}), "Retry 프레임")
        assert per_second.analyze(_beacons(), {}).lines[2].split("|")[4].strip() == "-"

    def test_signal(self):
        assert "TX RSSI 측정 불가" in "".join(signal_quality.analyze(_data(rssi=""), SAMPLE_ROLES).lines)
        assert "TX 프레임 없음" in "".join(signal_quality.analyze(_data(STA2), SAMPLE_ROLES).lines)

    @pytest.mark.parametrize("tail, expected", [
        ([False], "Retry burst 1건"),   # 뒤에 제어트래픽이 없다
        ([], "Retry burst 1건"),        # 캡처가 burst 도중에 끝났다
        (None, "Retry burst 측정 불가"),
    ])
    def test_retry_burst(self, tail, expected):
        frames = _beacons(3) if tail is None else [
            make_frame(number=i, epoch=1000 + i, retry=r) for i, r in enumerate([False, True, True, True, *tail])]
        assert retry_burst.analyze(frames, {}).lines[0].startswith(expected)

    def test_quiet_capture_still_says_no_burst(self):
        assert retry_burst.analyze(_data(), {}).lines == ["Retry burst 없음"]

    def test_roaming_without_ping_is_not_lossless(self):
        frames = _numbered(_data() + [
            make_frame(epoch=1005.0, subtype="11"),
            make_frame(epoch=1005.01, subtype="0")])
        text = "\n".join(roaming_impact.analyze(frames, SAMPLE_ROLES).lines)
        assert "이 구간에 ping 없음" in text and "손실 없음" not in text

    def test_diagnosis_names_what_was_not_measured(self):
        roles = {AP1: SAMPLE_ROLES[AP1], STA1: SAMPLE_ROLES[STA1]}
        partly = "\n".join(diagnosis.analyze(_data(), roles).lines)
        assert "측정한 항목은 정상 (측정 불가: Ping)" in partly
        assert "Ping: 측정 불가" in partly and "0손실" not in partly and "OK:" not in partly

        nothing = [make_frame(number=i, epoch=1000 + i, subtype="4", ra=BROADCAST, rssi="") for i in range(3)]
        assert "판단 불가" in "\n".join(diagnosis.analyze(nothing, roles).lines)

        full = diagnosis.analyze(_numbered(_data() + _pings(STA1, "10.0.0.2", "1")), roles).lines
        assert any(line.endswith("i  정상") for line in full) and "  OK: WARNING 없음" in full

    def test_diagnosis_counts_unanswered_requests(self):
        roles = {AP1: SAMPLE_ROLES[AP1], STA1: SAMPLE_ROLES[STA1]}
        text = "\n".join(diagnosis.analyze(_pings(STA1, "10.0.0.2", "1", reply=False), roles).lines)
        assert "응답이 잡히지 않은 흐름의 요청 10건" in text


def test_stored_results_keep_their_wording(monkeypatch):
    """예전 결과에는 새 키가 없다. 점수도 글도 그대로 열려야 한다."""
    result, diag, _ = _analyze(monkeypatch, _beacons() + _data())
    diag["health"] = {"score": 100, "grade": "양호", "color": "green"}
    for key in ("retry_base", "loss_unmeasured", "loss_unanswered"):
        del diag["summary"][key]
    for sta in diag["sta_diags"]:
        del sta["metrics"]["retry_base"]
        sta["scores"]["roaming"] = None
    report = build_report_markdown(result)
    assert "**건강도 100/100 (양호)** — 중대 문제 없음" in report
    assert "ICMP 트래픽 없음" in report
    assert "로밍 측정 불가" not in report


@pytest.mark.skipif(not shutil.which("node"), reason="node 없음")
def test_screen_helper_tells_unmeasured_from_zero():
    script = """
    const R = require(process.argv[1]).create({});
    const none = { retry_base: 0, total: 5, retry: 0, retry_pct: 0 };
    const zero = { retry_base: 5, total: 5, retry: 0, retry_pct: 0 };
    const stored = { total: 0, retry: 0, retry_pct: 0 };
    console.log(JSON.stringify([none, zero, stored].map(p =>
      [R.unmeasured(p), R.pct(p), R.value(p), R.text(p), R.countText(p)])));
    """
    out = subprocess.run(["node", "-e", script, str(ROOT / "static/js/retry.js")],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [
        [True, None, None, "측정 불가", "retry 측정 불가 (데이터 프레임 없음)"],
        [False, 0, 0, "0%", "retry 0/5 (0%)"],
        [False, 0, 0, "0%", "retry 0/0 (0%)"],
    ]
