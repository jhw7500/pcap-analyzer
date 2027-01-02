"""재시도율의 분모 — 한 장치 앞으로 보낸 데이터 프레임만 센다 (이슈 #99).

ACK·Beacon이 캡처에 저장됐는지에 따라 같은 시험의 재시도율이 달라지던 문제의 회귀
시험이다.
"""
import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import analyzer.pipeline as pipeline
import config
from analyzer.core import thresholds as th
from tests.conftest import AP1, STA1, make_frame

BROADCAST = "ff:ff:ff:ff:ff:ff"
AP2 = "aa:bb:cc:00:00:09"
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("subtype, ra, expected", [
    ("32", AP1, True),                     # Data
    ("36", AP1, True),                     # Null (절전 알림) — ACK를 받는다
    ("40", AP1, True),                     # QoS Data
    ("44", AP1, True),                     # QoS Null
    ("11", AP1, False),                    # Auth
    ("5", STA1, False),                    # ProbeResp
    ("8", BROADCAST, False),               # Beacon
    ("4", BROADCAST, False),               # 방송 ProbeReq
    ("40", BROADCAST, False),              # 방송 데이터
    ("40", "01:00:5e:00:00:fb", False),    # IPv4 멀티캐스트
    ("40", "33:33:00:00:00:01", False),    # IPv6 멀티캐스트
    ("29", STA1, False),                   # ACK
    ("25", STA1, False),                   # BlockAck
    ("24", STA1, False),                   # BlockAckReq
    ("27", STA1, False),                   # RTS
    ("40", "", False),                     # 받는 쪽을 모름
    ("", AP1, False),                      # 종류를 모름
])
def test_denominator_is_unicast_data(subtype, ra, expected):
    assert make_frame(subtype=subtype, ra=ra).is_unicast_data is expected


def _exchange():
    """AP 둘과 STA 하나의 20초 교환. AP1 구간이 AP2 구간보다 재시도가 많다."""
    frames = []
    for i in range(1200):
        up = i % 2 == 0
        ap = AP1 if i < 600 else AP2
        frames.append(make_frame(
            number=i + 1, epoch=1000.0 + i / 60,
            ta=STA1 if up else ap, ra=ap if up else STA1, bssid=ap,
            retry=i % 10 in ((0, 1, 2, 3) if i < 600 else (0, 1)),
            mcs=str(7 if i % 3 else 5), mcs_phy="HE", nss="2",
            tcp_len="0" if i % 7 == 0 else "", tcp_flags="0x10" if i % 7 == 0 else "",
        ))
    frames.append(make_frame(number=1201, epoch=1000.001, ta=AP1, ra=STA1, subtype="1"))
    frames.append(make_frame(number=1202, epoch=1010.001, ta=AP2, ra=STA1, subtype="1", bssid=AP2))
    return frames


def _overhead():
    """같은 교환을 제어·관리 프레임까지 저장하는 장비로 찍었을 때 더 남는 것.

    마지막 것은 단말이 이미 채널을 떠나 응답 없이 되풀이되는 ProbeResp다.
    """
    extra = []
    for i in range(1200):
        sender = STA1 if i % 2 else (AP1 if i < 600 else AP2)
        extra.append(make_frame(
            number=5000 + i, epoch=1000.0 + i / 60 + 0.004, subtype="29", ta="",
            ra=sender, bssid="", mcs="", data_rate="24",
        ))
    for i in range(190):
        ap = AP1 if i % 2 else AP2
        extra.append(make_frame(
            number=7000 + i, epoch=1000.05 + i / 10, subtype="8", ta=ap,
            ra=BROADCAST, bssid=ap, mcs="5", mcs_phy="HE", nss="2",
        ))
        extra.append(make_frame(
            number=8000 + i, epoch=1000.06 + i / 10, subtype="40", ta=ap,
            ra=BROADCAST, bssid=ap, mcs="5", mcs_phy="HE", nss="2",
        ))
        extra.append(make_frame(
            number=9000 + i, epoch=1000.07 + i / 10, subtype="5", ta=ap,
            ra=STA1, bssid=ap, mcs="5", mcs_phy="HE", nss="2", retry=i % 4 != 0,
        ))
    return extra


def _analyze(monkeypatch, frames):
    frames = sorted((copy.copy(f) for f in frames), key=lambda f: f.epoch)
    monkeypatch.setattr(pipeline, "extract_frames", lambda *a, **kw: frames)
    monkeypatch.setattr(pipeline, "detect_tshark_version",
                        lambda *a, **kw: {"version": "test", "path": "tshark"})
    monkeypatch.setattr(config, "detect_tshark", lambda: "tshark")
    monkeypatch.setattr(os.path, "getsize", lambda *a, **kw: 1000)
    return pipeline.run_analysis("wireless.pcapng")


@pytest.fixture
def plain(monkeypatch):
    return _analyze(monkeypatch, _exchange())


@pytest.fixture
def with_overhead(monkeypatch):
    return _analyze(monkeypatch, _exchange() + _overhead())


def _rates(node, path=""):
    """결과 안의 모든 재시도율을 {경로: 값}으로 모은다.

    장치 이름의 순번(AP1, AP2)은 프레임이 많은 순서라 경로에서 빼고, 목록은 순번 대신
    시각으로 가리킨다. 데이터 프레임이 없는 구간(Beacon만 있던 초)은 비율이 없다.
    """
    found = {}
    if isinstance(node, dict):
        if node.get("retry_base") == 0:
            return found
        for key, value in node.items():
            if key == "retry_pct":
                found[path] = value
            else:
                name = re.sub(r"^(AP|STA)[0-9]+", r"\1", str(key))
                found.update(_rates(value, f"{path}/{name}"))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            at = value.get("epoch", value.get("start", i)) if isinstance(value, dict) else i
            found.update(_rates(value, f"{path}/{at}"))
    return found


def _text_rates(result):
    """텍스트 섹션에서 재시도를 말하는 줄의 백분율."""
    return [
        (section["title"], re.findall(r"\d+(?:\.\d+)?%", line))
        for section in result["text_sections"]
        for line in [section["summary"], *section["lines"]]
        if re.search("retry", line, re.I) and "%" in line
    ]


def test_rate_does_not_depend_on_captured_overhead(plain, with_overhead):
    """ACK·Beacon이 저장됐는지와 관계없이 결과의 모든 재시도율이 같다."""
    a, b = _rates(plain["structured"]), _rates(with_overhead["structured"])
    # 넣은 프레임이 실제로 세어졌는지(같은 입력을 비교한 것이 아닌지) 먼저 본다.
    assert with_overhead["structured"]["overview"]["total_frames"] == (
        plain["structured"]["overview"]["total_frames"] + 1770)
    assert a["/overview"] == pytest.approx(30.0, abs=0.01)
    assert len(a) > 40
    assert b == a


def test_text_rates_do_not_depend_on_captured_overhead(plain, with_overhead):
    a = _text_rates(plain)
    assert {title.split(".")[0] for title, _ in a} >= {"1", "2", "11"}
    assert _text_rates(with_overhead) == a


def test_judgment_does_not_depend_on_captured_overhead(plain, with_overhead):
    a, b = plain["structured"]["diagnosis"], with_overhead["structured"]["diagnosis"]
    # 재시도율 30%는 주의(20%, 75점)와 위험(40%, 25점)의 한가운데다.
    for d in (a, b):
        assert d["component_scores"]["retry"] == 50
        assert [s["scores"]["retry"] for s in d["sta_diags"]] == [50]
    retry_issues = [
        [(i["severity"], i["msg"]) for i in d["issues"] if "retry" in i["msg"].lower()]
        for d in (a, b)
    ]
    assert retry_issues[0] and retry_issues[1] == retry_issues[0]


def test_every_rate_matches_its_own_counts(with_overhead):
    """재시도율을 가진 항목은 분모(retry_base)와 분자를 함께 싣고, 셋이 맞는다."""
    checked = []

    def walk(node):
        if isinstance(node, dict):
            if "retry_pct" in node and ("total" in node or "total_frames" in node):
                retry = node.get("retry", node.get("retry_count"))
                if retry is not None:
                    den = node["retry_base"]
                    assert den <= node.get("total", node.get("total_frames"))
                    assert node["retry_pct"] == pytest.approx(
                        100 * retry / den if den else 0, abs=0.06)
                    checked.append(den)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    # debug 시계열은 데이터 프레임만 넣어 만들므로 total이 곧 분모다.
    walk({k: v for k, v in with_overhead["structured"].items() if k != "debug"})
    assert len(checked) > 30


def test_totals_still_count_every_frame(with_overhead):
    """분모를 바꿔도 프레임 수(초당 전송량 그래프의 원천)는 전체 그대로다."""
    s = with_overhead["structured"]
    assert sum(p["total"] for p in s["per_second"]["timeline"]) == s["overview"]["total_frames"]
    assert sum(p["retry_base"] for p in s["per_second"]["timeline"]) == s["overview"]["retry_base"]
    assert s["overview"]["retry_base"] == 1200


def test_evidence_lists_only_counted_retries(with_overhead):
    """재시도율의 근거 프레임에 분모 밖의 재전송(ProbeResp)을 섞지 않는다."""
    diag = with_overhead["structured"]["diagnosis"]["sta_diags"][0]
    refs = next(i for i in diag["issues"] if i["msg"].startswith("Retry율"))["frame_refs"]
    assert refs and max(refs) < 5000


def test_burst_survives_interleaved_acks():
    """연속 재시도 사이에 ACK가 저장돼 있어도 같은 연속으로 센다."""
    from analyzer.core.modules import retry_burst, retry_mcs

    data = [
        make_frame(number=i, epoch=1000 + i / 100, retry=i < 4, mcs=str(7 - i), tcp_len="0", tcp_flags="0x10")
        for i in range(6)
    ]
    acks = [make_frame(number=50 + i, epoch=1000.005 + i / 100, subtype="29", ta="", ra=STA1, mcs="")
            for i in range(6)]
    mixed = sorted(data + acks, key=lambda f: f.epoch)
    assert retry_burst.analyze(data, {}).summary.startswith("burst 1건")
    assert retry_burst.analyze(mixed, {}).summary == retry_burst.analyze(data, {}).summary
    assert retry_mcs.analyze(mixed, {}).summary == retry_mcs.analyze(data, {}).summary


@pytest.mark.parametrize("arp_ms, last_ms, last_kind, delay", [
    (12, 510, "icmp", "2.0ms"),     # 다음 데이터 프레임보다 먼저 온 ARP
    (30, 510, "icmp", "20.0ms"),    # 다음 데이터 프레임보다 나중에 온 ARP
    (30, 510, "data", "20.0ms"),    # 뒤따르는 제어 트래픽이 방송 ARP뿐
])
def test_burst_delay_counts_broadcast_arp(arp_ms, last_ms, last_kind, delay):
    """분모에서 빠지는 방송 ARP도 재전송 묶음 뒤의 첫 제어 트래픽이 될 수 있다."""
    from analyzer.core.modules import retry_burst

    def at(ms, **kw):
        return make_frame(number=ms + 1, epoch=1000 + ms / 1000, **kw)

    last = {"icmp_type": "8"} if last_kind == "icmp" else {}
    frames = [at(0, retry=True), at(5, retry=True), at(10, retry=True), at(20),
              at(arp_ms, ta=AP1, ra=BROADCAST, arp_opcode="1"), at(last_ms, **last)]
    frames.sort(key=lambda f: f.epoch)
    assert retry_burst.analyze(frames, {}).summary == f"burst 1건, 지연 avg {delay}"


def test_burst_delay_does_not_depend_on_stored_acks():
    """묶음 뒤를 살피는 범위(50프레임)를 캡처에 저장된 ACK가 채워 버리면 안 된다."""
    from analyzer.core.modules import retry_burst

    data = [make_frame(number=i + 1, epoch=1000 + i / 100, retry=i < 3,
                       icmp_type="8" if i == 4 else "") for i in range(5)]
    acks = [make_frame(number=100 + i, epoch=1000.031 + i / 10000, subtype="29", ta="", ra=STA1)
            for i in range(60)]
    alone = retry_burst.analyze(data, {}).summary
    assert alone.startswith("burst 1건")
    assert retry_burst.analyze(_by_time(data, acks), {}).summary == alone


def test_broadcast_data_neither_extends_nor_ends_a_burst():
    """방송 데이터는 재전송되지 않는 프레임이라 묶음의 길이에 넣지도, 묶음을 끊지도 않는다."""
    from analyzer.core.modules import retry_burst

    def run(*kinds):
        frames = [
            make_frame(number=i + 1, epoch=1000 + i / 100, retry=k in "RB",
                       ra=BROADCAST if k in "bB" else AP1, icmp_type="8" if k == "i" else "")
            for i, k in enumerate(kinds)
        ]
        return retry_burst.analyze(frames, {}).summary

    assert run(*"RRbRdi").startswith("burst 1건")
    assert run(*"RRBdi") == "burst 없음"


@pytest.mark.parametrize("pct, score", [(0, 100), (10, 100), (20, 75), (40, 25), (50, 0), (90, 0)])
def test_score_follows_thresholds(pct, score):
    """주의 경계는 75점, 위험 경계는 25점 — 옛 기준(5%, 15%)이 주던 점수와 같다."""
    assert th.retry_rate_score(pct) == score


def test_policy_is_recorded_in_result(plain):
    assert plain["structured"]["overview"]["retry_policy"] == {
        "basis": "unicast_data", "warn_pct": th.RETRY_WARN_PCT, "danger_pct": th.RETRY_DANGER_PCT,
    }


# ── 재시도율을 쓰는 나머지 분석 ──


def _sent(n, retried, *, start=1000.0, ap=AP1, first=1, **kw):
    """start부터 1초 안에 STA1이 보낸 데이터 n개, 앞의 retried개가 재전송."""
    return [make_frame(number=first + i, epoch=start + i / (n + 1), ra=ap, bssid=ap,
                       retry=i < retried, **kw) for i in range(n)]


def _acks(n, start=1000.0, first=5000, ap=AP1):
    return [make_frame(number=first + i, epoch=start + (i + 0.5) / (n + 1), subtype="29",
                       ta=ap, ra=STA1, bssid=ap, mcs="") for i in range(n)]


def _by_time(*groups):
    return sorted((f for g in groups for f in g), key=lambda f: f.epoch)


ROLES = {
    AP1: {"role": "AP", "name": "AP1", "count": 1},
    AP2: {"role": "AP", "name": "AP2", "count": 1},
    STA1: {"role": "STA", "name": "STA1", "count": 1},
}


def test_per_minute_rate_counts_data_only():
    from analyzer.core.modules import per_second

    lines = per_second.analyze(_by_time(_sent(10, 3), _acks(10)), {}).lines
    assert [c.strip() for c in lines[0].split("|")[1:5]] == ["Total", "Data", "Retry", "R%"]
    assert [c.strip() for c in lines[2].split("|")[1:5]] == ["20", "10", "3", "30%"]


@pytest.mark.parametrize("worse, message", [(18, "차이 미미"), (25, "현저히 높음")])
def test_ap_comparison_uses_data_rate_and_new_gap(worse, message):
    """AP 사이의 차이는 주의 경계(20%p)를 넘을 때만 지적한다."""
    from analyzer.core.modules import compare_ap

    frames = _by_time(
        _sent(100, 2), _acks(100), _sent(100, 2 + worse, ap=AP2, first=200))
    text = "\n".join(compare_ap.analyze(frames, ROLES).lines)
    assert "2.0%" in text and f"{2 + worse}.0%" in text
    assert message in text


@pytest.mark.parametrize("retried, problem", [(11, 0), (13, 1)])
def test_roaming_impact_marks_only_a_burst(retried, problem):
    """로밍 뒤 3초의 재시도율이 60%를 넘어야 문제로 센다(55%는 아니다)."""
    from analyzer.core.modules import roaming_impact

    frames = _by_time(
        [make_frame(number=900, epoch=999.9, subtype="11"),
         make_frame(number=901, epoch=999.95, subtype="2")],
        _sent(20, retried), _acks(20))
    section = roaming_impact.analyze(frames, ROLES)
    assert section.summary == f"로밍 1건, 문제 {problem}건"
    assert f"retry {retried * 5}% ({retried}/20)" in "\n".join(section.lines)


@pytest.mark.parametrize("retried, cause", [(7, "불명"), (9, "Retry 증가 (45%)"), (13, "Retry 폭증 (65%)")])
def test_loss_cause_uses_data_rate(retried, cause):
    from analyzer.core.modules.ping_loss import _diagnose_loss

    frames = _by_time(_sent(20, retried), _acks(20))
    assert _diagnose_loss(frames[20], ROLES, frames=frames)["cause"] == cause


@pytest.mark.parametrize("retried, cause", [(7, "unknown"), (9, "high_retry")])
def test_delay_cause_uses_data_rate(retried, cause):
    from analyzer.web.delay_analysis import _find_cause

    second = {"epoch": 1000, "total": 40, "retry": retried, "retry_base": 20}
    assert _find_cause(1000.0, 1000.5, [], [second]) == cause


def test_peaks_need_the_warning_rate_and_enough_data():
    from analyzer.web.structured import _device_entry_stats

    def peaks(*groups):
        return _device_entry_stats(_by_time(*groups), lambda f: True, STA1, "STA")["retry_peaks"]

    assert [p["retry_pct"] for p in peaks(_sent(60, 15))] == [25.0]
    assert peaks(_sent(60, 9)) == []                    # 15%: 주의 경계 미만
    assert peaks(_sent(20, 15), _acks(60)) == []        # 데이터 프레임이 20개뿐


def test_mcs_hotspot_is_relative_to_the_device_rate():
    """평균 30%인 장치에서 55%인 MCS는 평균보다 20%p 넘게 높으므로 지적한다."""
    from analyzer.core.indexer import FrameIndex
    from analyzer.web.structured import _structured_diagnosis

    frames = _sent(40, 22, mcs="7", mcs_phy="HE")
    hot = {"total": 40, "retry": 22, "retry_base": 40, "retry_pct": 55.0}
    result = _structured_diagnosis({
        "overview": {"total_frames": 40, "retry_pct": 30},
        "signal": {"stas": {"STA1": {"mac": STA1, "rssi_avg": -50}}},
        "device_stats": {"STA1": {"retry_pct": 30, "mcs_retry_by_phy": {"HE": {"7": hot}}}},
    }, frames, FrameIndex(frames, ROLES))
    assert [i["msg"] for i in result["sta_diags"][0]["issues"] if "MCS7" in i["msg"]] == [
        "HE MCS7 retry 55.0% (22/40) — 특정 MCS 집중 재전송"]


def test_sniffer_series_carries_its_denominator():
    from analyzer.core.merge import MergeResult
    from analyzer.web.structured import _structured_sniffer_compare

    compared = _structured_sniffer_compare(MergeResult(
        frames=[], per_source={"w1": _by_time(_sent(10, 3), _acks(10)), "w2": _sent(10, 3)},
        offsets={}, stats={"coverage": {}}, warnings=[]))
    points = [compared["series"][tag][0] for tag in ("w1", "w2")]
    assert [(p["frames"], p["retry"], p["retry_base"]) for p in points] == [(20, 3, 10), (10, 3, 10)]


def _few_data(result):
    """데이터 프레임은 몇 개뿐이고 나머지는 방송인 MCS와 구간을 결과에 넣는다."""
    thin = {"total": 400, "retry": 5, "retry_base": 6, "retry_pct": 83.3, "epoch": 1000}
    for stats in (result["structured"]["system_stats"],
                  *result["structured"]["device_stats"].values()):
        stats["mcs_retry_by_phy"]["HE"]["11"] = thin
        stats["per_bucket"].append(thin)
    return result


def test_prompt_and_report_skip_thin_samples(plain):
    """표본이 충분한지는 전체 프레임이 아니라 데이터 프레임으로 가린다."""
    from ai.prompts import build_review_prompt
    from analyzer.web.report import build_report_markdown

    result = _few_data(plain)
    assert "83.3%" not in build_review_prompt(result["structured"])
    report = build_report_markdown(result)
    assert "83.3%" not in report
    row = result["structured"]["system_stats"]["mcs_retry_by_phy"]["HE"]["7"]
    assert f"| HE | MCS7 | {row['retry_base']:,} |" in report


def test_report_shows_the_denominator_of_each_mcs(with_overhead):
    """MCS 표의 개수 칸은 방송 프레임까지 센 수가 아니라 비율의 분모다."""
    from analyzer.web.report import build_report_markdown

    row = with_overhead["structured"]["system_stats"]["mcs_retry_by_phy"]["HE"]["5"]
    assert row["total"] > row["retry_base"]
    assert f"| HE | MCS5 | {row['retry_base']:,} |" in build_report_markdown(with_overhead)


# ── 수정 전에 저장된 결과 ──


def _old(result):
    """수정 전 결과의 모양 — 새 키가 하나도 없다."""
    def strip(node):
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in ("retry_base", "retry_policy")}
        if isinstance(node, list):
            return [strip(v) for v in node]
        return node
    return strip(json.loads(json.dumps(result)))


def test_ai_prompt_uses_the_basis_of_the_result(plain):
    from ai.prompts import build_review_prompt
    from ai.reviewer import build_system_prompt

    new, old = plain["structured"], _old(plain)["structured"]
    assert "Retry율: ≤20% 양호 / 20~40% 주의 / >40% 위험" in build_system_prompt(new)
    assert "Retry율: ≤5% 양호 / 5~15% 주의 / >15% 위험" in build_system_prompt(old)
    assert "한 장치 앞으로 보낸 데이터 프레임 1,200개" in build_review_prompt(new)
    assert "전체 프레임" in next(
        line for line in build_review_prompt(old).splitlines() if line.startswith("- 전체 Retry율"))


def test_ai_prompt_shows_each_rate_with_its_own_counts(with_overhead):
    """비율 옆에는 그 비율을 낸 재전송 수와 분모를 적는다. 옛 결과의 분모는 전체 프레임이다."""
    from ai.prompts import build_review_prompt

    def lines(result):
        text = build_review_prompt(result["structured"]).splitlines()
        return ([x for x in text if x.startswith("- 프레임: 총")],
                [x for x in text if x.startswith("- Retry 피크 구간")])

    stat = with_overhead["structured"]["system_stats"]
    peak = max((b for b in stat["per_bucket"] if b["retry_base"] > 50), key=lambda b: b["retry_pct"])
    assert stat["retry_base"] < stat["total_frames"] and peak["retry_base"] < peak["total"]
    for result, key, whole in ((with_overhead, "retry_base", "retry_base"),
                               (_old(with_overhead), "total", "total_frames")):
        devices, peaks = lines(result)
        assert any(f"Retry {stat['retry_count']:,}/{stat[whole]:,} (" in x for x in devices)
        assert any(f"% ({peak['retry']:,}/{peak[key]:,}, MCS" in x for x in peaks)


def test_report_names_the_denominator_only_for_new_results(plain):
    from analyzer.web.report import build_report_markdown

    new, old = build_report_markdown(plain), build_report_markdown(_old(plain))
    assert "한 장치 앞으로 보낸 데이터 프레임 기준" in new and "| PHY | MCS | 데이터 |" in new
    assert "데이터 프레임" not in old and "| PHY | MCS | 전체 |" in old


def test_incident_file_keeps_the_old_basis_for_old_results():
    """사건 파일은 열 때마다 계산하므로 예전 결과에는 예전 분모와 경계를 써야 한다."""
    from analyzer.casefile_builder import _window_retry_pct, build_casefile

    policy = {"basis": "unicast_data", "warn_pct": 20, "danger_pct": 40}
    point = {"epoch": 1000, "total": 100, "retry": 18}
    new = {"overview": {"retry_policy": policy},
           "per_second": {"timeline": [{**point, "retry_base": 60}]}}
    old = {"overview": {}, "per_second": {"timeline": [point]}}
    assert _window_retry_pct(new, 999, 1001) == 30.0
    assert _window_retry_pct(old, 999, 1001) == 18.0
    assert th.retry_limits(new) == (20, 40)
    assert th.retry_limits(old) == th.retry_limits(None) == (5, 15)

    loss = {"epoch": 1000.5, "status": "loss", "src": "a", "dst": "b", "seq": "1",
            "req_num": 1}
    messages = []
    for s in (new, old):
        result = {"id": "x", "structured": {**s, "ping": {"full_list": [loss]}}}
        messages.append("Retry(" in json.dumps(build_casefile(result), ensure_ascii=False))
    assert messages == [False, True]        # 30%는 새 경계 40% 아래, 18%는 옛 경계 15% 위


@pytest.mark.parametrize("retried, base, burst", [
    (5, 8, True), (3, 4, True), (2, 2, False), (6, 10, False), (0, 0, False),
])
def test_short_window_burst_needs_a_few_retries(retried, base, burst):
    """짧은 구간은 낱개 재전송만으로 폭주가 되지 않는다."""
    assert th.is_retry_burst(retried, base) is burst


@pytest.mark.skipif(not shutil.which("node"), reason="node 없음")
def test_screen_helper_falls_back_to_the_old_basis():
    """화면은 새 결과에는 결과에 적힌 기준을, 옛 결과에는 옛 분모와 옛 색을 쓴다."""
    script = """
    const R = require(process.argv[1]);
    const policy = { basis: 'unicast_data', warn_pct: 20, danger_pct: 40 };
    const now = R.create({ overview: { retry_policy: policy } });
    const old = R.create({ overview: {} });
    console.log(JSON.stringify([
      now.base({ total: 100, retry_base: 40 }), now.base({ total: 100, retry_base: 0 }),
      old.base({ total: 100 }), old.base({ frames: 70 }),
      now.pct({ total: 100, retry_base: 40, retry: 10 }), now.pct({ total: 9, retry_base: 0, retry: 0 }),
      old.pct({ total: 100, retry: 10 }),
      [20, 21, 40, 41].map(v => now.level(v)), [10, 11, 20, 21].map(v => old.level(v)),
      now.isHigh(41), now.isHigh(40), old.isHigh(16), old.isHigh(15),
      now.countText({ total: 4000, retry_base: 1200, retry: 30, retry_pct: 2.5 }),
      old.countText({ total: 4000, retry: 30, retry_pct: 0.8 }), now.countText({ total: 9 }),
    ]));
    """
    out = subprocess.run(["node", "-e", script, str(ROOT / "static/js/retry.js")],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [
        40, 0, 100, 70, 25, None, 10,
        ["good", "warn", "warn", "danger"], ["good", "warn", "warn", "danger"],
        True, False, True, False,
        "retry 30/1,200 (2.5%)", "retry 30/4,000 (0.8%)", "retry 0/9 (0%)",
    ]


def test_screens_load_the_helper_before_the_charts():
    html = (ROOT / "templates/analysis.html").read_text(encoding="utf-8")
    assert 0 < html.index("/static/js/retry.js") < html.index("/static/js/charts.js")
    for name in ("charts.js", "timeline.js"):
        src = (ROOT / "static/js" / name).read_text(encoding="utf-8")
        assert "RetryRate.create(DATA)" in src
        # 분모나 기준을 화면 코드가 따로 계산하면 두 값이 갈린다.
        assert not re.search(r"\.retry\s*/\s*\w+\.(total|frames)\b", src)
        assert not re.search(r"retry_pct\s*>\s*\d", src)
        # 막대에 올린 설명은 비율과 그 분모를 함께 만드는 countText로만 쓴다.
        assert "retryRate.countText" in src
        assert not re.search(r"customdata[^\n]*\.retry_pct", src)
        assert not re.search(r"\bretry %\{customdata", src)
