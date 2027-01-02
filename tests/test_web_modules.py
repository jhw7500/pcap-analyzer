"""웹 시각화 분석 모듈 테스트."""
import time

import pytest

from analyzer.core.indexer import FrameIndex
from analyzer.web.delay_analysis import analyze_delays
from analyzer.web.anomaly_frames import detect_anomalies
from analyzer.web.signal_cliff import analyze_signal_cliffs
from analyzer.web.evidence import (
    cliff_evidence,
    mcs_hotspot_evidence,
    network_legacy_evidence,
)
from tests.conftest import make_frame, SAMPLE_ROLES, STA1, STA2, AP1


class TestAnalyzeDelays:
    def test_empty_data(self):
        result = analyze_delays(
            {"pairs": [], "losses": []},
            {"sequences": []},
            {"timeline": []},
        )
        assert result["delay_zones"] == []
        assert result["summary"]["total_zones"] == 0

    def test_detects_high_rtt_zone(self):
        # 10 normal pings + 3 high RTT pings
        pairs = [{"epoch": 1000 + i, "rtt_ms": 5.0} for i in range(10)]
        pairs += [{"epoch": 1010 + i, "rtt_ms": 100.0} for i in range(3)]
        result = analyze_delays(
            {"pairs": pairs, "losses": []},
            {"sequences": []},
            {"timeline": []},
        )
        assert result["summary"]["total_zones"] >= 1

    def test_detects_loss_zone(self):
        pairs = [{"epoch": 1000 + i, "rtt_ms": 5.0} for i in range(5)]
        losses = [{"epoch": 1010.0}, {"epoch": 1011.0}]
        result = analyze_delays(
            {"pairs": pairs, "losses": losses},
            {"sequences": []},
            {"timeline": []},
        )
        assert result["summary"]["total_zones"] >= 1

    def test_roaming_cause_detection(self):
        pairs = [{"epoch": 1000 + i, "rtt_ms": 5.0} for i in range(10)]
        pairs += [{"epoch": 1010, "rtt_ms": 200.0}]
        roaming = {"sequences": [{"auth_epoch": 1010.5}]}
        result = analyze_delays(
            {"pairs": pairs, "losses": []},
            roaming,
            {"timeline": []},
        )
        zones = result["delay_zones"]
        if zones:
            assert zones[0]["cause"] == "roaming"

    FLOW = ("10.0.0.9", "10.0.0.1", "1")

    def _loss_zone_cause(self, roamer, stations):
        src, dst, ident = self.FLOW
        losses = [{"epoch": 1010.0, "src": src, "dst": dst, "ident": ident}]
        roaming = {"sequences": [{"auth_epoch": 1010.5, "sta": roamer}]}
        result = analyze_delays(
            {"pairs": [], "losses": losses}, roaming, {"timeline": []},
            stations_by_flow=stations,
        )
        return result["delay_zones"][0]["cause"]

    def test_other_stations_roaming_is_not_the_cause(self):
        stations = {self.FLOW: {STA1}}
        assert self._loss_zone_cause(STA1, stations) == "roaming"
        assert self._loss_zone_cause(STA2, stations) == "unknown"

    def test_unknown_station_keeps_every_roaming_as_candidate(self):
        """어느 장치의 ping인지 모르면 걸러낼 근거가 없다."""
        assert self._loss_zone_cause(STA2, {}) == "roaming"


class TestDetectAnomalies:
    def test_empty(self):
        result = detect_anomalies({"total_frames": 0})
        assert result["anomalies"] == []

    def test_deauth_detected(self):
        result = detect_anomalies({
            "total_frames": 1000,
            "subtype_dist": {"12": 15},
            "protocol_dist": {},
        })
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "deauth_disassoc"
        assert anomalies[0]["severity"] == "high"

    def test_excessive_probe_req(self):
        result = detect_anomalies({
            "total_frames": 100,
            "subtype_dist": {"4": 25},  # 25%
            "protocol_dist": {},
        })
        anomalies = result["anomalies"]
        types = [a["type"] for a in anomalies]
        assert "excessive_probe_req" in types

    def test_arp_storm(self):
        result = detect_anomalies({
            "total_frames": 100,
            "subtype_dist": {},
            "protocol_dist": {"ARP": 15},  # 15%
        })
        anomalies = result["anomalies"]
        types = [a["type"] for a in anomalies]
        assert "arp_storm" in types

    def test_no_anomalies_normal(self):
        result = detect_anomalies({
            "total_frames": 10000,
            "subtype_dist": {"40": 8000, "8": 1000},
            "protocol_dist": {"802.11": 9000},
        })
        assert len(result["anomalies"]) == 0


class TestSignalCliffs:
    def test_empty(self):
        result = analyze_signal_cliffs({"stas": {}})
        assert result == {}

    def test_no_cliff_stable_signal(self):
        timeline = [{"epoch": 1000 + i * 0.1, "rssi": -50, "mcs": 7} for i in range(20)]
        result = analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})
        assert result["STA1"]["cliffs"] == []

    def test_cliff_detected(self):
        # Stable at -50, then drop to -70
        timeline = [{"epoch": 1000 + i * 0.1, "rssi": -50, "mcs": 7} for i in range(15)]
        timeline += [{"epoch": 1001.5 + i * 0.1, "rssi": -70, "mcs": 3} for i in range(10)]
        result = analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})
        cliffs = result["STA1"]["cliffs"]
        assert len(cliffs) >= 1
        assert cliffs[0]["drop_db"] >= 10

    def test_moving_average_no_longer_emitted(self):
        # moving_avg는 소비자가 0건인데 RSSI 샘플당 dict를 만들어 대용량 캡처
        # 결과 JSON을 크게 부풀렸다 — 제거됐다.
        timeline = [{"epoch": 1000 + i * 0.1, "rssi": -55 + (i % 3), "mcs": 7} for i in range(25)]
        result = analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})
        assert "moving_avg" not in result["STA1"]

    def test_few_points_skipped(self):
        timeline = [{"epoch": 1000 + i, "rssi": -50, "mcs": 7} for i in range(5)]
        result = analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})
        assert result["STA1"]["cliffs"] == []
        assert "moving_avg" not in result["STA1"]

    def test_legacy_raw_sample_timeline_still_supported(self):
        # 구버전 결과(rssi_min/rssi_max 없는 프레임당 원샘플)도 분기 없이 그대로
        # 판정된다 — serialized-result-backward-compat.
        timeline = [{"epoch": 1000 + i * 0.1, "rssi": -50, "mcs": 7} for i in range(15)]
        timeline += [{"epoch": 1001.5 + i * 0.1, "rssi": -70, "mcs": 3} for i in range(10)]
        result = analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})
        cliffs = result["STA1"]["cliffs"]
        assert len(cliffs) >= 1
        assert cliffs[0]["rssi_before"] == -50
        assert cliffs[0]["rssi_after"] == -70


class TestMcsHotspotEvidence:
    def _index(self, frames):
        return FrameIndex(frames, dict(SAMPLE_ROLES))

    def test_modern_phy_match(self):
        # HE MCS7 retry 프레임 3건 + 비매칭 프레임.
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, retry=True,
                       mcs="7", mcs_phy="HE"),
            make_frame(number=2, epoch=1001.0, ta=STA1, ra=AP1, retry=True,
                       mcs="7", mcs_phy="HE"),
            make_frame(number=3, epoch=1002.0, ta=STA1, ra=AP1, retry=True,
                       mcs="7", mcs_phy="HE"),
            # 비매칭: 다른 MCS / non-retry / 다른 PHY.
            make_frame(number=4, epoch=1003.0, ta=STA1, ra=AP1, retry=True,
                       mcs="3", mcs_phy="HE"),
            make_frame(number=5, epoch=1004.0, ta=STA1, ra=AP1, retry=False,
                       mcs="7", mcs_phy="HE"),
        ]
        idx = self._index(frames)
        refs, window = mcs_hotspot_evidence(STA1, "HE", "7", frames, idx)
        assert set(refs) == {1, 2, 3}
        assert window == {"start_epoch": 1000.0, "end_epoch": 1002.0}

    def test_legacy_match(self):
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, retry=True,
                       mcs="", mcs_phy="Legacy", data_rate="6"),
            make_frame(number=2, epoch=1001.0, ta=STA1, ra=AP1, retry=True,
                       mcs="", mcs_phy="", data_rate="6"),
            make_frame(number=3, epoch=1002.0, ta=STA1, ra=AP1, retry=True,
                       mcs="", mcs_phy="Legacy", data_rate="54"),
        ]
        idx = self._index(frames)
        refs, window = mcs_hotspot_evidence(STA1, "Legacy", "6", frames, idx)
        assert set(refs) == {1, 2}
        assert window is not None

    def test_no_match_returns_empty(self):
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, retry=False,
                       mcs="7", mcs_phy="HE"),
        ]
        idx = self._index(frames)
        assert mcs_hotspot_evidence(STA1, "HE", "7", frames, idx) == ([], None)


class TestCliffEvidence:
    def _index(self, frames):
        return FrameIndex(frames, dict(SAMPLE_ROLES))

    def test_frames_near_cliff(self):
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1),
            make_frame(number=2, epoch=1000.5, ta=STA1, ra=AP1),
            make_frame(number=3, epoch=1005.0, ta=STA1, ra=AP1),  # 멀리
        ]
        idx = self._index(frames)
        cliffs = [{"epoch": 1000.2, "drop_db": 15}]
        refs, window = cliff_evidence(STA1, cliffs, frames, idx)
        assert set(refs) == {1, 2}
        assert window == {"start_epoch": 1000.2, "end_epoch": 1000.2}

    def test_frames_and_window_cover_the_whole_drop(self):
        """급강하는 떨어진 뒤 3초까지 보고 판정하므로 구간도 그때까지다."""
        frames = [make_frame(number=i, epoch=1000.0 + i, ta=STA1, ra=AP1) for i in range(20)]
        cliffs = [{"epoch": 1012, "duration_sec": 1, "drop_db": 15}, {"epoch": 1003, "duration_sec": 2, "drop_db": 15}]
        refs, window = cliff_evidence(STA1, cliffs, frames, self._index(frames))
        assert refs == [2, 3, 4, 5, 6, 11, 12, 13, 14]
        assert window == {"start_epoch": 1003.0, "end_epoch": 1016.0}
        # 긴 하락 안에 짧은 하락이 들어 있어도 긴 쪽의 끝까지 본다.
        cliffs = [{"epoch": 1004, "duration_sec": 8, "drop_db": 15}, {"epoch": 1005, "duration_sec": 1, "drop_db": 15}]
        refs, _ = cliff_evidence(STA1, cliffs, frames, self._index(frames))
        assert refs == list(range(3, 14))

    def test_empty_cliffs_returns_empty(self):
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1)]
        idx = self._index(frames)
        assert cliff_evidence(STA1, [], frames, idx) == ([], None)

    def test_fallback_to_lowest_rssi(self):
        # cliff epoch 근처(±1s)엔 프레임 없지만 worst cliff ±5s 안에 RSSI 프레임 존재.
        frames = [
            make_frame(number=1, epoch=1003.0, ta=STA1, ra=AP1, rssi="-80,-82"),
            make_frame(number=2, epoch=1004.0, ta=STA1, ra=AP1, rssi="-60,-62"),
        ]
        idx = self._index(frames)
        cliffs = [{"epoch": 1000.0, "drop_db": 20}]
        refs, window = cliff_evidence(STA1, cliffs, frames, idx)
        assert refs == [1]  # 최저 RSSI(-80) 프레임
        assert window == {"start_epoch": 1000.0, "end_epoch": 1000.0}


class TestNetworkLegacyEvidence:
    def test_collects_legacy_frames(self):
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, mcs_phy="Legacy",
                       data_rate="6"),
            make_frame(number=2, epoch=1001.0, ta=STA1, ra=AP1, mcs_phy=""),
            make_frame(number=3, epoch=1002.0, ta=STA1, ra=AP1, mcs_phy="HE", mcs="7"),
        ]
        idx = FrameIndex(frames, dict(SAMPLE_ROLES))
        refs, window = network_legacy_evidence(frames, idx)
        assert set(refs) == {1, 2}
        assert window == {"start_epoch": 1000.0, "end_epoch": 1001.0}

    def test_no_legacy_returns_empty(self):
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, mcs_phy="HE", mcs="7"),
        ]
        idx = FrameIndex(frames, dict(SAMPLE_ROLES))
        assert network_legacy_evidence(frames, idx) == ([], None)


def _seconds(*levels, swing=0, start=1000, step=1):
    """step초마다 평균이 levels이고 그 안에서 위아래로 swing만큼 흔들리는 신호."""
    return [{"epoch": start + i * step, "rssi": float(v), "rssi_min": v - swing, "rssi_max": v + swing, "n": 50}
            for i, v in enumerate(levels)]


def _cliffs(timeline):
    return analyze_signal_cliffs({"stas": {"STA1": {"rssi_timeline": timeline}}})["STA1"]


class TestSustainedDrop:
    """급강하는 앞뒤 3초의 중간값이 10dB 이상 떨어진 경우만 센다."""

    def test_lasting_drop_is_one_event(self):
        r = _cliffs(_seconds(*[-50] * 10, *[-65] * 10))
        assert r["cliffs"] == [{"epoch": 1009, "rssi_before": -50.0, "rssi_after": -65.0,
                                "drop_db": 15.0, "duration_sec": 1}]
        assert r["momentary"] == {"count": 0, "max_db": 0}

    def test_steep_slide_is_one_event_with_the_full_drop(self):
        r = _cliffs(_seconds(*[-50] * 8, -54, -58, -62, -66, -70, *[-74] * 8))
        assert len(r["cliffs"]) == 1
        assert r["cliffs"][0]["drop_db"] >= 20

    def test_ordinary_swing_is_reference_only(self):
        """평균은 그대로인데 1초 안에서 20dB씩 흔들리는 신호 — 실제 캡처에서 흔하다."""
        r = _cliffs(_seconds(*[-60] * 40, swing=10))
        assert r["cliffs"] == []
        assert r["momentary"]["count"] > 5 and r["momentary"]["max_db"] == 20

    def test_one_second_dip_is_reference_only(self):
        r = _cliffs(_seconds(*[-50] * 10, -70, *[-50] * 10))
        assert r["cliffs"] == [] and r["momentary"] == {"count": 1, "max_db": 20}

    def test_two_second_dip_counts(self):
        assert len(_cliffs(_seconds(*[-50] * 10, -70, -70, *[-50] * 10))["cliffs"]) == 1

    def test_each_separate_drop_is_counted(self):
        r = _cliffs(_seconds(*([-50] * 8 + [-65] * 8) * 3))
        assert [c["epoch"] for c in r["cliffs"]] == [1007, 1023, 1039]

    def test_just_under_ten_db_is_not_a_drop(self):
        assert _cliffs(_seconds(*[-50] * 10, *[-59.9] * 10))["cliffs"] == []
        assert len(_cliffs(_seconds(*[-50] * 10, *[-60] * 10))["cliffs"]) == 1
        # 소수 계산 오차로 9.999…가 되는 값도 10dB다.
        assert len(_cliffs(_seconds(*[-63.6] * 10, *[-73.6] * 10))["cliffs"]) == 1

    def test_drop_at_the_end_of_the_capture_is_counted(self):
        """마지막 두 초에서야 떨어져도 마지막 세 초의 중간값은 떨어져 있다."""
        assert len(_cliffs(_seconds(*[-50] * 10, -65, -65))["cliffs"]) == 1

    def test_levels_far_apart_in_time_are_not_compared(self):
        """한참 안 보이다 다시 나타난 장치 — 그 사이 언제 떨어졌는지 모른다."""
        r = _cliffs(_seconds(*[-50] * 10) + _seconds(*[-70] * 10, start=1100))
        assert r["cliffs"] == [] and r["momentary"]["count"] == 0

    def test_station_seen_every_few_seconds_is_compared(self):
        for step in (2, 5):
            r = _cliffs(_seconds(*[-50] * 10, *[-85] * 10, step=step))
            assert [c["drop_db"] for c in r["cliffs"]] == [35]
            assert r["momentary"]["count"] == 0 and r["unclear"] == []

    def test_gentle_slide_of_a_rarely_seen_station_is_not_a_drop(self):
        """5초마다 5dB — 비교하는 초들이 25초에 걸쳐 있어 중간값 차이는 10dB를 넘는다."""
        r = _cliffs(_seconds(*[-50] * 6, *range(-55, -80, -5), *[-80] * 6, step=5))
        assert r == {"cliffs": [], "momentary": {"count": 0, "max_db": 0}, "unclear": []}

    def test_drop_with_too_little_around_it_is_not_called_a_swing(self):
        """앞뒤로 몇 초씩 안 보이면 이어졌는지 모른다 — 흔들림이라고도 하지 않는다."""
        r = _cliffs(_seconds(*[-50] * 9) + _seconds(-50, -85, start=1020) + _seconds(*[-85] * 9, start=1040))
        assert r["cliffs"] == [] and r["momentary"]["count"] == 0
        assert [(u["epoch"], u["drop_db"]) for u in r["unclear"]] == [(1020, 35)]
        # 1초 안에서 벌어졌고 앞뒤 5초가 비어 있다.
        r = _cliffs(_seconds(*[-60] * 10) + _seconds(-60, swing=10, start=1020) + _seconds(*[-60] * 9, start=1040))
        assert r["momentary"]["count"] == 0 and len(r["unclear"]) == 1

    def test_slower_slide_is_not_called_a_swing(self):
        """초당 3dB씩 10초 — 앞뒤 3초의 차이는 9dB뿐이지만 30dB가 떨어져 돌아오지 않는다."""
        r = _cliffs(_seconds(*[-50] * 10, *range(-53, -80, -3), *[-80] * 10))
        assert r["cliffs"] == [] and r["momentary"]["count"] == 0 and r["unclear"]

    @pytest.mark.parametrize("step", [2, 3])
    @pytest.mark.parametrize("swing", [3, 4])
    def test_slide_that_also_swings_is_not_called_a_swing(self, step, swing):
        """흔들리면 1~2초 만에 10dB가 벌어져 앞뒤 3초의 차이가 작다 — 그래도 30dB가 떨어져 돌아오지 않는다."""
        r = _cliffs(_seconds(*[-50] * 12, *range(-50 - step, -80, -step), *[-80] * 12, swing=swing))
        assert r["cliffs"] == [] and r["momentary"]["count"] == 0 and r["unclear"]

    def test_swing_that_came_back_before_a_later_drop_is_still_a_swing(self):
        """10초 안에 급강하가 뒤따라도, 그 전에 제 수준으로 돌아온 흔들림은 흔들림이다."""
        r = _cliffs(_seconds(*[-50] * 12, -62, *[-50] * 4, *[-75] * 12))
        assert len(r["cliffs"]) == 1 and r["unclear"] == []
        assert r["momentary"] == {"count": 1, "max_db": 12}

    def test_swing_that_came_back_before_a_later_slide_is_still_a_swing(self):
        """제 수준으로 돌아온 흔들림은, 급강하로 세지 않는 느린 하락이 뒤따라도 흔들림이다."""
        t = _seconds(*[-50] * 12, -62, -50, *range(-50, -80, -3), *[-80] * 12)
        r = _cliffs(t)
        assert r["cliffs"] == [] and r["momentary"] == {"count": 1, "max_db": 12}
        assert r["unclear"] and all(u["epoch"] > t[12]["epoch"] for u in r["unclear"])

    @pytest.mark.parametrize("levels", [
        [-50] * 10 + [-70] * 4 + [-82] + [-74] * 12,
        [-50] * 12 + [-62] + [-54] * 4 + [-75] * 12,
        [-40] * 10 + [-60] * 4 + [-72] + [-64] * 4 + [-85] * 12,
    ], ids=["after", "before", "between"])
    def test_counted_drop_nearby_does_not_turn_a_swing_into_a_slide(self, levels):
        """흔들린 뒤 4dB 낮아졌을 뿐이다 — 곁에서 이미 급강하로 센 낙폭을 그 흔들림에 더하지 않는다."""
        r = _cliffs(_seconds(*levels))
        assert r["cliffs"] and r["momentary"] == {"count": 1, "max_db": 12} and r["unclear"] == []

    def test_slow_drift_of_a_rarely_seen_station_does_not_hide_its_swing(self):
        """5초에 한 번 보이는 장치 — 10초 너머의 느린 변화까지 그 흔들림의 탓으로 보지 않는다."""
        t = _seconds(*[-50 - 2 * i for i in range(20)], step=5)
        t[10].update(rssi_min=t[10]["rssi"] - 6, rssi_max=t[10]["rssi"] + 6)
        r = _cliffs(t)
        assert r["momentary"] == {"count": 1, "max_db": 12} and r["unclear"] == []

    def test_swings_around_a_lasting_drop_are_sorted_out(self):
        r = _cliffs(_seconds(*[-50] * 10, -70, *[-50] * 10, *[-65] * 10, -85, *[-65] * 10, *[-80] * 10))
        assert len(r["cliffs"]) == 2 and r["unclear"] == []
        assert r["momentary"] == {"count": 2, "max_db": 20}

    def test_swing_inside_an_earlier_drop_is_not_counted_again(self):
        t = _seconds(*[-50] * 10, -62, *[-75] * 10, *[-90] * 10)
        t[11].update(rssi_min=-85, rssi_max=-70)  # 첫 급강하가 끝나는 초 안에서도 흔들렸다
        r = _cliffs(t)
        assert len(r["cliffs"]) == 2 and r["momentary"]["count"] == 0 and r["unclear"] == []

    def test_long_capture_with_many_drops_stays_fast(self):
        """급강하와 흔들림이 모두 많아도 걸리는 시간은 길이에 비례한다."""
        def took(n):
            timeline = _seconds(*([-50] * 4 + [-70] * 4) * n, swing=10)
            start = time.process_time()
            assert len(_cliffs(timeline)["cliffs"]) == n
            return time.process_time() - start
        small = max(min(took(500) for _ in range(3)), 0.005)
        assert min(took(4000) for _ in range(2)) < 24 * small  # 길이는 8배, 전수 비교면 50배를 넘는다

    def test_event_runs_from_the_last_high_second_to_the_first_low_one(self):
        # 떨어지는 초가 반씩 섞여 중간값이 되어도 구간에는 떨어진 순간이 들어 있다.
        c, = _cliffs(_seconds(*[-50] * 10, -62, *[-75] * 10))["cliffs"]
        assert (c["epoch"], c["duration_sec"]) == (1009, 2)
        # 그 앞이 낮았다가 올라온 뒤라 늦게 기준을 넘어도 떨어지기 직전 초에서 시작한다.
        c, = _cliffs(_seconds(*[-59] * 8, -50, -50, *[-62] * 10))["cliffs"]
        assert (c["epoch"], c["duration_sec"]) == (1009, 1)

    def test_seconds_without_a_level_are_skipped(self):
        t = _seconds(*[-50] * 10, *[-65] * 10)
        t[4]["rssi"] = t[4]["rssi_min"] = t[4]["rssi_max"] = None
        assert len(_cliffs(t)["cliffs"]) == 1

    def test_short_signal_has_no_reference_figure(self):
        assert _cliffs(_seconds(*[-50] * 5)) == {"cliffs": []}


class TestMomentaryDrop:
    """순간 흔들림 — 1초 묶음의 최대·최소로 잰다. 심각도를 붙이지 않는 참고 수치다."""

    def test_drop_inside_one_second(self):
        # 이웃 묶음과의 차이는 10dB에 못 미치고, 한 묶음 안의 최대·최소만 12dB 벌어진다.
        t = _seconds(*[-58] * 12)
        t[5] = {"epoch": 1005, "rssi": -56, "rssi_min": -62, "rssi_max": -50}
        assert _cliffs(t) == {"cliffs": [], "momentary": {"count": 1, "max_db": 12}, "unclear": []}

    def test_drop_hidden_by_the_average(self):
        t = _seconds(*[-50] * 12) + [{"epoch": 1012, "rssi": -52.0, "rssi_min": -70, "rssi_max": -50}]
        assert _cliffs(t) == {"cliffs": [], "momentary": {"count": 1, "max_db": 20}, "unclear": []}

    def test_lasting_drop_is_not_counted_twice(self):
        """하강 도중의 묶음은 최대·최소 차이도 크다 — 급강하로 이미 센 구간은 뺀다."""
        t = _seconds(*[-50] * 5, *[-70] * 8)
        for k, (hi, lo) in enumerate([(-50, -58), (-58, -66), (-66, -70)], start=5):
            t[k] = {"epoch": 1000 + k, "rssi": (hi + lo) / 2, "rssi_min": lo, "rssi_max": hi}
        r = _cliffs(t)
        assert len(r["cliffs"]) == 1 and r["momentary"]["count"] == 0

    def test_steady_signal_has_none(self):
        assert _cliffs(_seconds(*[-50] * 12)) == {"cliffs": [], "momentary": {"count": 0, "max_db": 0}, "unclear": []}


class TestReportLossBasis:
    """리포트 요약이 **판정에 쓴 값**과 그 근거를 드러내야 한다.

    유선 확정과 무선 관측이 다를 때 하나만 적으면 독자가 어느 쪽을 본 건지 모른다 —
    실측에서 유선 0.38% vs 무선 8.24%로 20배 차이가 난다.
    """

    def _section(self, summary):
        from analyzer.web.report import _health_section

        diag = {
            "health": {"score": 90, "grade": "양호"},
            "component_scores": {"retry": 90, "loss": 96, "roaming": 100},
            "summary": summary,
            "issues": [],
            "sta_diags": [],
        }
        return "\n".join(_health_section(diag))

    def test_wired_basis_shows_both_numbers(self):
        out = self._section({
            "retry_pct": 3, "loss_pct": 8.24,
            "loss_pct_used": 0.38, "loss_basis": "wired_gt",
        })
        assert "Ping Loss 0.38% (유선 확정)" in out
        assert "무선 관측 8.24%" in out, "커버리지 차이를 감추면 안 된다"

    def test_wireless_basis_labeled(self):
        out = self._section({
            "retry_pct": 3, "loss_pct": 8.24,
            "loss_pct_used": 8.24, "loss_basis": "wireless_observed",
        })
        assert "Ping Loss 8.24% (무선 관측)" in out
        assert "무선 관측 8.24%" not in out.replace("(무선 관측)", "")

    def test_legacy_result_without_basis(self):
        """구버전 result에는 loss_pct_used/loss_basis가 없다 — 기존처럼 찍혀야 한다."""
        out = self._section({"retry_pct": 3, "loss_pct": 8.24})
        assert "Ping Loss 8.24%" in out


class TestLossBasisVocabularyParity:
    """판정 근거 어휘가 Python·JS 양쪽에서 갈라지지 않는지 고정한다.

    JS는 Python 상수를 import할 수 없어 `charts.js`가 같은 키·라벨을 손으로 들고
    있다. 주석으로 안내는 했지만 강제 수단이 없으면 라벨을 한쪽만 고쳤을 때
    화면만 달라지는 **무음 회귀**가 된다 — 그 순간을 이 테스트가 잡는다.
    """

    def _js_map(self):
        import re
        from pathlib import Path

        src = Path("static/js/charts.js").read_text(encoding="utf-8")
        m = re.search(r"const LOSS_BASIS_LABEL = \{([^}]*)\}", src)
        assert m, "charts.js에서 LOSS_BASIS_LABEL 정의를 찾지 못했다"
        return dict(re.findall(r"(\w+)\s*:\s*'([^']*)'", m.group(1)))

    def test_keys_and_labels_match_python(self):
        from analyzer.web.structured import LOSS_BASIS_LABELS

        assert self._js_map() == LOSS_BASIS_LABELS

    def test_report_uses_the_same_labels(self):
        """report.py도 같은 정의를 쓰는지 — 자체 dict로 갈라진 적이 있다."""
        import inspect

        from analyzer.web import report

        src = inspect.getsource(report._health_section)
        assert "LOSS_BASIS_LABELS" in src
        assert '"유선 확정"' not in src and '"무선 관측"' not in src
