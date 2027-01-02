"""pipeline 구조화 함수 테스트."""

from tests.conftest import make_frame, AP1, STA1, SAMPLE_ROLES
from analyzer.core.indexer import FrameIndex
from analyzer.pipeline import (
    _structured_overview,
    _structured_signal,
    _structured_ping,
    _structured_roaming,
    _structured_per_second,
    _structured_device_stats,
    _structured_system_stats,
    _structured_diagnosis,
)
from analyzer.casefile_builder import _filter_ping_window, build_casefile
from analyzer.core.ping_matching import ping_losses, ping_pairs


def _build(frames, roles=None):
    roles = roles or SAMPLE_ROLES
    index = FrameIndex(frames, roles)
    return frames, roles, index


class TestStructuredOverview:
    def test_empty(self):
        result = _structured_overview([], {}, None)
        assert result["total_frames"] == 0

    def test_normal(self, sample_frames, sample_roles):
        result = _structured_overview(sample_frames, sample_roles, None)
        assert result["total_frames"] == 10
        assert result["duration_sec"] > 0
        assert "protocol_dist" in result
        assert "devices" in result


class TestStructuredSignal:
    def test_with_stas(self):
        frames = [
            make_frame(number=i, epoch=1000 + i, ta=STA1, ra=AP1, rssi=f"{-55 - i}")
            for i in range(10)
        ]
        f, r, idx = _build(frames)
        result = _structured_signal(f, r, idx)
        assert "STA1(0002)" in result["stas"]
        sta = result["stas"]["STA1(0002)"]
        assert sta["rssi_avg"] is not None
        assert sta["frame_count"] > 0

    def test_no_sta_frames(self):
        # STA가 있지만 RSSI 프레임이 없는 경우
        frames = [make_frame(number=1, epoch=1000, ta=AP1, ra=STA1, rssi="")]
        f, r, idx = _build(frames)
        result = _structured_signal(f, r, idx)
        for sta_info in result["stas"].values():
            assert sta_info["frame_count"] == 0 or sta_info["rssi_avg"] is None


class TestStructuredPing:
    def test_custom_timeout_is_preserved_and_classifies_late(self):
        frames = [
            make_frame(number=1, epoch=1000, icmp_type="8", ip_src="10.0.0.1",
                       ip_dst="10.0.0.2", icmp_seq="1"),
            make_frame(number=2, epoch=1001.5, icmp_type="0", ip_src="10.0.0.2",
                       ip_dst="10.0.0.1", icmp_seq="1"),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES, reply_timeout_sec=1.0)
        assert result["stats"]["reply_timeout_sec"] == 1.0
        assert result["stats"]["late_count"] == 1
        assert ping_pairs(result)[0]["status"] == "late"

    def test_matched_pair(self):
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="1",
                ta=AP1,
                ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 1
        assert len(ping_losses(result)) == 0
        assert result["stats"]["count"] == 1

    def test_unmeasurable_when_unidirectional(self):
        # 단방향 캡처: request만 있고 짝꿍 reply 흐름이 없음 → 무선 손실로 단정 불가
        # → losses=0, unmeasurable=1 로 분류 (loss로 보고하지 않음)
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_losses(result)) == 0
        assert len(ping_pairs(result)) == 0
        assert result["stats"]["unmeasurable_count"] == 1
        assert result["stats"]["capture_mode"] == "unidirectional"

    def test_loss_when_bidirectional_unmatched(self):
        # 양방향 캡처에서 reply 없는 request → 확정 loss
        frames = [
            make_frame(
                number=1, epoch=1000, icmp_type="8",
                ip_src="10.0.0.1", ip_dst="10.0.0.2",
                icmp_seq="1", ta=STA1, ra=AP1,
            ),
            # 같은 흐름(=swap된 src/dst + 같은 ident)에 reply가 하나라도 있으면 양방향 인식
            make_frame(
                number=2, epoch=1000.5, icmp_type="0",
                ip_src="10.0.0.2", ip_dst="10.0.0.1",
                icmp_seq="2", ta=AP1, ra=STA1,
            ),
            # seq=1에 대한 reply는 없음 → 확정 loss
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_losses(result)) == 1
        assert len(ping_pairs(result)) == 0
        assert result["stats"]["capture_mode"] == "bidirectional"

    def test_bidi_reply_missing_is_confirmed_loss(self):
        # 양방향 흐름에서 req(seq=1)는 있고 같은 seq의 reply는 없음 → 확정 무선 손실
        frames = [
            make_frame(number=1, epoch=1000, icmp_type="8",
                       ip_src="10.0.0.1", ip_dst="10.0.0.2", icmp_seq="1"),
            make_frame(number=2, epoch=1001, icmp_type="8",
                       ip_src="10.0.0.1", ip_dst="10.0.0.2", icmp_seq="2"),
            make_frame(number=3, epoch=1001.01, icmp_type="0",
                       ip_src="10.0.0.2", ip_dst="10.0.0.1", icmp_seq="2"),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert result["stats"]["reply_missing"] == 1  # seq=1
        assert result["stats"]["verified_cycle"] == 1  # seq=2
        assert len(ping_pairs(result)) == 1  # seq=2 매칭됨
        # losses 에는 seq=1의 req entry가 들어가야 함
        assert any(L["seq"] == "1" for L in ping_losses(result))

    def test_bidi_request_missing_is_capture_issue_not_loss(self):
        # reply(seq=1)만 보이고 같은 seq의 req가 없음 → 캡처 누락 (무선 OK)
        # 양방향으로 인식되려면 같은 흐름에 req 1건 이상 필요
        frames = [
            make_frame(number=1, epoch=1000, icmp_type="8",
                       ip_src="10.0.0.1", ip_dst="10.0.0.2", icmp_seq="2"),
            make_frame(number=2, epoch=1000.01, icmp_type="0",
                       ip_src="10.0.0.2", ip_dst="10.0.0.1", icmp_seq="2"),
            # seq=1 reply만 있고 그에 대응하는 req는 캡처에 없음
            make_frame(number=3, epoch=999.5, icmp_type="0",
                       ip_src="10.0.0.2", ip_dst="10.0.0.1", icmp_seq="1"),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert result["stats"]["request_missing"] == 1
        assert result["stats"]["reply_missing"] == 0
        # 캡처 누락된 reply는 observations로 노출
        assert any(o["seq"] == "1" and o["direction"] == "reply" for o in result["observations"])

    def test_seq_gap_detected_as_loss_in_unidirectional(self):
        # 단방향이라도 흐름 안의 seq 갭은 진짜 무선 손실로 잡힘 (seq=2 누락)
        frames = [
            make_frame(number=1, epoch=1000, icmp_type="8",
                       ip_src="10.0.0.1", ip_dst="10.0.0.2", icmp_seq="1"),
            make_frame(number=2, epoch=1001, icmp_type="8",
                       ip_src="10.0.0.1", ip_dst="10.0.0.2", icmp_seq="3"),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert result["stats"]["seq_gap_losses"] == 1
        assert len(ping_losses(result)) == 1
        assert ping_losses(result)[0]["seq"] == "2"
        assert ping_losses(result)[0]["status"] == "loss_gap"

    def test_empty(self):
        result = _structured_ping([], SAMPLE_ROLES)
        assert result["full_list"] == []

    def test_seq_reuse_time_window(self):
        # 동일 (src,dst,seq)를 1분 간격으로 재사용 — 각각 매칭되어야 함
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="1",
                ta=AP1,
                ra=STA1,
            ),
            # 60초 뒤 seq=1 재사용
            make_frame(
                number=3,
                epoch=1060,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=4,
                epoch=1060.010,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="1",
                ta=AP1,
                ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 2
        assert len(ping_losses(result)) == 0
        # RTT 차이 확인 (5ms, 10ms)
        rtts = sorted(p["rtt_ms"] for p in ping_pairs(result))
        assert rtts[0] == 5.0
        assert rtts[1] == 10.0

    def test_request_outside_window_no_rtt_but_not_loss(self):
        # req와 reply가 30초 초과 떨어짐 → RTT 매칭은 실패하지만
        # 양쪽 seq=99가 모두 관측됐으므로 무선 손실은 아님 (verified_cycle).
        # Phase 2b 교차 검증의 핵심 의미: "reply가 시간상 너무 늦게 와도
        # 캡처에는 존재함" 은 진짜 무선 손실로 단정할 수 없음.
        frames = [
            make_frame(
                number=1, epoch=1000, icmp_type="8",
                ip_src="10.0.0.1", ip_dst="10.0.0.2",
                icmp_seq="99", ta=STA1, ra=AP1,
            ),
            make_frame(
                number=2, epoch=1031, icmp_type="0",
                ip_src="10.0.0.2", ip_dst="10.0.0.1",
                icmp_seq="99", ta=AP1, ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 0  # RTT 매칭은 윈도우 초과로 실패
        assert len(ping_losses(result)) == 0  # 무선 손실 아님 (양쪽 다 관측됨)
        assert result["stats"]["verified_cycle"] == 1
        assert result["stats"]["reply_missing"] == 0
        assert result["stats"]["capture_mode"] == "bidirectional"

    def test_duplicate_reply_only_first_matches(self):
        # 하나의 req에 reply 2개 → 첫 번째만 매칭
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="7",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="7",
                ta=AP1,
                ra=STA1,
            ),
            make_frame(
                number=3,
                epoch=1000.010,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="7",
                ta=AP1,
                ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 1
        assert ping_pairs(result)[0]["reply_num"] == 2  # 첫 reply만

    def test_reply_without_request_ignored(self):
        # reply만 있고 대응 req 없음
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="5",
                ta=AP1,
                ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 0
        assert len(ping_losses(result)) == 0

    def test_no_seq_uses_fifo_fallback(self):
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="",
                ta=AP1,
                ra=STA1,
            ),
        ]
        result = _structured_ping(frames, SAMPLE_ROLES)
        assert len(ping_pairs(result)) == 1
        assert len(ping_losses(result)) == 0


class TestStructuredRoaming:
    def test_sequence(self):
        frames = [
            make_frame(number=1, epoch=1000, ta=STA1, ra=AP1, subtype="11"),  # Auth
            make_frame(
                number=2, epoch=1000.05, ta=STA1, ra=AP1, subtype="0"
            ),  # AssocReq
        ]
        result = _structured_roaming(frames, SAMPLE_ROLES)
        assert len(result["sequences"]) == 1
        assert result["sequences"][0]["gap_ms"] > 0

    def test_empty(self):
        result = _structured_roaming([], SAMPLE_ROLES)
        assert result["sequences"] == []


class TestStructuredPerSecond:
    def test_timeline(self):
        frames = [make_frame(number=i, epoch=1000 + i) for i in range(5)]
        result = _structured_per_second(frames)
        assert len(result["timeline"]) == 5

    def test_empty(self):
        result = _structured_per_second([])
        assert result["timeline"] == []


class TestStructuredDeviceStats:
    def test_stats(self, sample_frames, sample_roles, sample_index):
        result = _structured_device_stats(sample_frames, sample_roles, sample_index)
        assert len(result) > 0
        for name, stats in result.items():
            assert "total_frames" in stats
            assert "retry_pct" in stats


class TestStructuredSystemStats:
    def test_empty(self):
        assert _structured_system_stats([], None) == {}

    def test_stats(self, sample_frames, sample_index):
        result = _structured_system_stats(sample_frames, sample_index)
        # 전체 시스템 = 가상 단일 장치 (mac 없음, role=SYSTEM)
        assert result["mac"] == ""
        assert result["role"] == "SYSTEM"
        assert result["total_frames"] == len(sample_frames)
        # 시스템 송신 = f.ta가 존재하는 모든 프레임
        assert result["tx_frames"] == sum(1 for f in sample_frames if f.ta)

    def test_mcs_retry_by_phy_shape(self, sample_frames, sample_index):
        result = _structured_system_stats(sample_frames, sample_index)
        # mcs_retry_by_phy는 mcs_by_phy와 동일 키 구조여야 한다 (charts.js가 의존).
        assert set(result["mcs_retry_by_phy"]) == set(result["mcs_by_phy"])
        for phy, mcs_map in result["mcs_retry_by_phy"].items():
            assert set(mcs_map) == set(result["mcs_by_phy"][phy])
            for entry in mcs_map.values():
                assert set(entry) == {"total", "retry", "retry_pct"}
                assert entry["retry"] <= entry["total"]
                assert 0 <= entry["retry_pct"] <= 100


class TestStructuredDiagnosis:
    def test_health_score(self):
        structured = {
            "overview": {"total_frames": 1000, "retry_pct": 5},
            "ping": {"stats": {"loss_pct": 2}},
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured)
        assert result["health"]["score"] > 0
        assert result["health"]["grade"] in ("양호", "주의", "위험")

    def test_health_ping_unavailable_loss_component_null(self):
        """ICMP가 전혀 없는 캡처: loss 컴포넌트는 None(측정 불가)으로 직렬화되고
        건강도는 retry/roaming 가중치만으로 재분배된다 (100점 만점 부풀림 방지)."""
        structured = {
            "overview": {"total_frames": 1000, "retry_pct": 50},
            "ping": {"stats": {"loss_pct": 0}, "pairs": [], "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured)
        assert result["component_scores"]["loss"] is None
        assert result["summary"]["loss_pct"] is None
        # retry 50% → retry_score=0, roam_score=100 → (0*0.3 + 100*0.3)/0.6 = 50
        # (loss가 100점이던 기존 방식이면 40이 아닌 다른 값으로 부풀려짐)
        assert result["health"]["score"] == 50

    def test_health_ping_available_keeps_three_way_weights(self):
        """ping 데이터가 있으면 기존 3-컴포넌트 가중(0.3/0.4/0.3)이 유지된다."""
        structured = {
            "overview": {"total_frames": 1000, "retry_pct": 0},
            "ping": {
                "stats": {"loss_pct": 10},
                "pairs": [{"rtt_ms": 5.0}] * 9,
                "losses": [{"epoch": 1000}],
            },
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured)
        assert result["component_scores"]["loss"] == 0  # 100 - 10*10
        assert result["summary"]["loss_pct"] == 10
        # 100*0.3 + 0*0.4 + 100*0.3 = 60
        assert result["health"]["score"] == 60

    def test_sta_retry_above_danger_is_high_severity(self):
        """canonical 기준(RETRY_DANGER_PCT=40): retry 45.2%는 high 판정.

        (구버전: structured 'medium', 종합진단 '정상' — 임계값 3벌 상충 회귀 가드)
        """
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=True)
            for i in range(20)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {"STA1(0002)": {"retry_pct": 45.2}},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        retry_issues = [
            i for i in result["sta_diags"][0]["issues"]
            if i.get("signal_type") == "high_retry"
        ]
        assert len(retry_issues) == 1
        assert retry_issues[0]["severity"] == "high"
        assert "40% 초과" in retry_issues[0]["msg"]

    def test_sta_retry_warn_band_is_medium_severity(self):
        """retry 30%(20~40% 주의 구간)는 medium 판정."""
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=True)
            for i in range(20)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "roaming": {"sequences": []},
            "device_stats": {"STA1(0002)": {"retry_pct": 30}},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        retry_issues = [
            i for i in result["sta_diags"][0]["issues"]
            if i.get("signal_type") == "high_retry"
        ]
        assert len(retry_issues) == 1
        assert retry_issues[0]["severity"] == "medium"

    def _problem_capture(self):
        """retry 폭증 + ping loss + 느린 로밍을 모두 자극하는 frames + structured."""
        frames = []
        n = 1
        # 네트워크 retry 폭증: STA1 송신 retry 프레임 200건 (한 10초 버킷)
        for i in range(200):
            frames.append(make_frame(
                number=n, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                subtype="40", retry=True,
            ))
            n += 1
        # 손실 ping request 프레임 (req_num으로 근거)
        loss_frames = []
        for i in range(6):
            f = make_frame(
                number=n, epoch=2100.0 + i, ta=STA1, ra=AP1,
                icmp_type="8", ip_src="10.0.0.2", ip_dst="10.0.0.1",
                icmp_seq=str(i + 1),
            )
            frames.append(f)
            loss_frames.append(f)
            n += 1
        # 느린 로밍 시퀀스 6건 (auth/assoc fnum + epoch 근거)
        sequences = []
        for i in range(6):
            auth = make_frame(number=n, epoch=2200.0 + i * 2, ta=STA1, ra=AP1, subtype="11")
            frames.append(auth)
            n += 1
            assoc = make_frame(number=n, epoch=2200.5 + i * 2, ta=STA1, ra=AP1, subtype="2")
            frames.append(assoc)
            n += 1
            sequences.append({
                "sta": STA1, "ap": AP1,
                "auth_epoch": auth.epoch, "assoc_epoch": assoc.epoch,
                "auth_fnum": auth.number, "assoc_fnum": assoc.number,
                "is_slow": True,
            })
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 30},
            "ping": {
                "stats": {"loss_pct": 15},
                "losses": [
                    {"req_num": f.number, "epoch": f.epoch, "seq": f.icmp_seq}
                    for f in loss_frames
                ],
            },
            "roaming": {"sequences": sequences},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        return structured, frames, index

    def test_issues_sorted_by_severity(self):
        structured, frames, index = self._problem_capture()
        result = _structured_diagnosis(structured, frames, index)
        issues = result["issues"]
        assert len(issues) > 0
        # high가 medium보다 먼저
        severities = [i["severity"] for i in issues]
        if "high" in severities and "medium" in severities:
            assert severities.index("high") < severities.index("medium")

    def test_every_issue_has_frame_refs_and_time_window(self):
        """AC1: 모든 진단 결론(issues/sta_diags issues)이 근거+time_window 동반."""
        structured, frames, index = self._problem_capture()
        result = _structured_diagnosis(structured, frames, index)

        assert result["issues"], "문제 캡처에서 issue가 생성되어야 한다"
        for iss in result["issues"]:
            assert iss.get("frame_refs"), f"근거 없는 issue: {iss['msg']!r}"
            assert all(isinstance(n, int) for n in iss["frame_refs"])
            tw = iss.get("time_window")
            assert tw is not None, f"time_window 없는 issue: {iss['msg']!r}"
            assert tw["end_epoch"] >= tw["start_epoch"]
            # frame_refs 상한 (대용량 캡처 안전)
            assert len(iss["frame_refs"]) <= 100

        for sd in result["sta_diags"]:
            for iss in sd["issues"]:
                assert iss.get("frame_refs"), f"근거 없는 STA issue: {iss['msg']!r}"
                assert iss.get("time_window") is not None

    def test_debug_block_is_bounded_and_grounded(self):
        """AC6: build_debug_block은 공유 축+다운샘플 시계열+근거 프레임을 bounded로."""
        from analyzer.web.evidence import build_debug_block, DEBUG_FRAME_CAP

        structured, frames, index = self._problem_capture()
        structured["per_second"] = {
            "timeline": [
                {"epoch": int(f.epoch), "total": 1, "retry": 1 if f.retry else 0}
                for f in frames
            ]
        }
        structured["diagnosis"] = _structured_diagnosis(structured, frames, index)
        debug = build_debug_block(structured, frames, index)

        assert "axis" in debug and "series" in debug and "frames" in debug
        assert set(debug["series"]) == {"rssi", "retry", "ping", "roaming"}
        assert len(debug["frames"]) <= DEBUG_FRAME_CAP
        # 디버그 프레임은 표시용 8개 컬럼을 모두 노출(+ 동기화용 보조 epoch)
        if debug["frames"]:
            from analyzer.web.frame_table import FRAME_ROW_KEYS
            assert set(FRAME_ROW_KEYS).issubset(debug["frames"][0])
            assert "epoch" in debug["frames"][0]
        # 모든 finding 근거 frame_number가 debug.frames에 포함됨
        debug_nums = {row["number"] for row in debug["frames"]}
        for iss in structured["diagnosis"]["issues"]:
            assert set(iss["frame_refs"]) & debug_nums, (
                f"근거 프레임이 debug 블록에 누락: {iss['msg']!r}"
            )

    def test_retry_evidence_includes_downlink_retries(self):
        """U1 회귀: retry_pct는 by_ta(TX)+by_ra(RX) 양쪽으로 계산되므로,
        다운링크(by_ra) retry만 있는 STA도 retry_bucket_evidence가 근거를
        반환해야 한다. by_ta만 보면 결론이 근거 없음으로 드롭됐다(regression)."""
        from analyzer.web.evidence import retry_bucket_evidence

        # STA1은 송신(by_ta) retry 0건; AP가 STA1에게 보낸(by_ra) retry만 존재
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i, ta=AP1, ra=STA1,
                       subtype="40", retry=True)
            for i in range(10)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        refs, window = retry_bucket_evidence(STA1, index)
        assert refs, "다운링크 retry 프레임이 근거로 잡혀야 한다"
        assert window is not None and window["end_epoch"] >= window["start_epoch"]

    def test_ping_loss_evidence_uses_anchor_for_loss_gap(self):
        """U4 회귀: loss_gap(req_num=None)도 anchor_num을 frame_ref로 사용해
        ping loss 결론이 근거 없음으로 드롭되지 않아야 한다(regression)."""
        from analyzer.web.evidence import ping_loss_evidence

        losses = [
            {"req_num": None, "anchor_num": 77, "epoch": 1000.0,
             "status": "loss_gap"},
        ]
        refs, window = ping_loss_evidence(losses)
        assert refs == [77]
        assert window is not None and window["start_epoch"] == 1000.0

    def test_debug_block_preserves_all_cited_frames_over_cap(self):
        """U3 회귀: cited 근거 frame(ref_set)이 DEBUG_FRAME_CAP을 넘어도
        다운샘플로 드롭되지 않아야 한다. 모든 finding이 최소 1개 근거를 보존해
        '증거 보기' grounding 불변식을 지킨다."""
        from analyzer.web.evidence import build_debug_block, DEBUG_FRAME_CAP

        total = DEBUG_FRAME_CAP + 500
        frames = [make_frame(number=i + 1, epoch=1000.0 + i) for i in range(total)]
        index = FrameIndex(frames, SAMPLE_ROLES)
        issues = []
        for start in range(0, total, 100):  # finding당 100 refs → ref_set > cap
            chunk = frames[start:start + 100]
            issues.append({
                "severity": "high", "category": "test",
                "msg": f"issue {start}", "action": "x",
                "frame_refs": [f.number for f in chunk],
                "time_window": {"start_epoch": chunk[0].epoch,
                                "end_epoch": chunk[-1].epoch},
            })
        structured = {
            "diagnosis": {"issues": issues, "sta_diags": []},
            "signal": {"stas": {}, "aps": {}},
            "ping": {"full_list": []},
            "roaming": {"sequences": []},
            "per_second": {"timeline": []},
        }
        debug = build_debug_block(structured, frames, index)
        debug_nums = {row["number"] for row in debug["frames"]}
        for iss in issues:
            assert set(iss["frame_refs"]) & debug_nums, (
                f"cited frame 전부 드롭됨: {iss['msg']!r}"
            )

    def test_debug_block_retry_series_is_per_frame(self):
        """U2 회귀: retry series는 per-frame으로 집계되어 retry_pct가 정상
        범위(≤100)여야 한다. per_second 집계를 per-frame 함수에 그대로 넣던
        버그에선 retry_pct가 수천 %까지 치솟았다."""
        from analyzer.web.evidence import build_debug_block

        frames = [
            make_frame(number=i + 1, epoch=1000.0 + i * 0.1, ta=STA1, ra=AP1,
                       subtype="40", retry=(i % 2 == 0))
            for i in range(100)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "diagnosis": {"issues": [], "sta_diags": []},
            "signal": {"stas": {}, "aps": {}},
            "ping": {"full_list": []},
            "roaming": {"sequences": []},
            # per_second 집계가 있어도 retry series는 per-frame을 써야 한다
            "per_second": {"timeline": [{"epoch": 1000, "total": 100, "retry": 50}]},
        }
        debug = build_debug_block(structured, frames, index)
        assert debug["series"]["retry"], "retry series가 생성되어야 한다"
        for pt in debug["series"]["retry"]:
            assert pt["retry_pct"] <= 100.0, f"retry_pct 왜곡: {pt['retry_pct']}"
            assert pt["total"] >= pt["retry"]

    def test_mcs_hotspot_issue_emitted(self):
        """P1-A: device_stats에 고-retry MCS 버킷(total>=30, retry_pct>=50) +
        매칭 retry 프레임이 있으면 signal_type 'mcs_hotspot' issue가 생성된다."""
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=True, mcs="7", mcs_phy="HE")
            for i in range(40)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 5},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {
                "STA1(0002)": {
                    "retry_pct": 5,
                    "mcs_retry_by_phy": {
                        "HE": {"7": {"total": 40, "retry": 40, "retry_base": 40, "retry_pct": 100.0}},
                    },
                },
            },
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        sta = result["sta_diags"][0]
        stypes = [i.get("signal_type") for i in sta["issues"]]
        assert "mcs_hotspot" in stypes
        hot = next(i for i in sta["issues"] if i.get("signal_type") == "mcs_hotspot")
        assert hot["frame_refs"] and hot["time_window"] is not None

    def test_signal_cliff_issue_emitted(self):
        """P1-B: signal_cliffs에 cliff >=2건 + 매칭 STA 프레임이 있으면
        signal_type 'signal_cliff' issue가 생성된다."""
        frames = [
            make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, subtype="40"),
            make_frame(number=2, epoch=1002.0, ta=STA1, ra=AP1, subtype="40"),
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {"STA1(0002)": {"retry_pct": 0}},
            "signal_cliffs": {
                "STA1(0002)": {"cliffs": [
                    {"epoch": 1000.0, "drop_db": 12},
                    {"epoch": 1002.0, "drop_db": 18},
                ]},
            },
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        sta = result["sta_diags"][0]
        stypes = [i.get("signal_type") for i in sta["issues"]]
        assert "signal_cliff" in stypes
        cliff = next(i for i in sta["issues"] if i.get("signal_type") == "signal_cliff")
        assert cliff["frame_refs"] and cliff["time_window"] is not None

    def test_cliff_high_retry_correlation_built(self):
        """P1-B: 같은 STA에서 cliff 윈도우가 high_retry 윈도우와 겹치면
        build_correlations가 correlation을 산출한다."""
        from analyzer.core.modules.causality import (
            build_correlations, SIG_SIGNAL_CLIFF, SIG_HIGH_RETRY,
        )
        diag = {
            "sta_diags": [{
                "name": "STA1", "mac": STA1,
                "issues": [
                    {"signal_type": SIG_SIGNAL_CLIFF, "msg": "급강하",
                     "severity": "high",
                     "time_window": {"start_epoch": 1000.0, "end_epoch": 1000.0},
                     "frame_refs": [1, 2]},
                    {"signal_type": SIG_HIGH_RETRY, "msg": "retry",
                     "severity": "high",
                     "time_window": {"start_epoch": 995.0, "end_epoch": 1005.0},
                     "frame_refs": [3, 4]},
                ],
            }],
            "issues": [],
        }
        corrs = build_correlations(diag)
        assert len(corrs) == 1
        types = {s["type"] for s in corrs[0]["signals"]}
        assert SIG_SIGNAL_CLIFF in types and SIG_HIGH_RETRY in types
        assert corrs[0]["title"] == "신호 급강하로 인한 retry 폭증"

    def test_network_legacy_heavy_issue_emitted(self):
        """P1-C: system_stats per_bucket의 legacy_pct 평균 >= 30이면
        network 'legacy_heavy' issue가 생성된다."""
        frames = [
            make_frame(number=i + 1, epoch=1000.0 + i, ta=STA1, ra=AP1,
                       mcs_phy="Legacy", data_rate="6")
            for i in range(10)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": len(frames), "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "system_stats": {
                "per_bucket": [
                    {"legacy_pct": 80.0, "tx_total": 10},
                ],
            },
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        stypes = [i.get("signal_type") for i in result["issues"]]
        assert "legacy_heavy" in stypes

    def _mcs_structured(self, sta_retry, mcs_map):
        return {
            "overview": {"total_frames": 40, "retry_pct": 5},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {
                "STA1(0002)": {"retry_pct": sta_retry, "mcs_retry_by_phy": mcs_map},
            },
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }

    def test_mcs_hotspot_below_threshold_excluded(self):
        """P1-A 음성: retry_pct가 max(50, sta_retry+20) 미만이면 미생성(절대 50 arm)."""
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=(i < 18), mcs="7", mcs_phy="HE")
            for i in range(40)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        # sta_retry=5 → threshold=max(50,25)=50; bucket 45% < 50 → 제외
        s = self._mcs_structured(5, {"HE": {"7": {"total": 40, "retry": 18, "retry_base": 40, "retry_pct": 45.0}}})
        result = _structured_diagnosis(s, frames, index)
        stypes = [i.get("signal_type") for i in result["sta_diags"][0]["issues"]]
        assert "mcs_hotspot" not in stypes

    def test_mcs_hotspot_sta_retry_arm_excluded(self):
        """P1-A 음성: 높은 sta_retry면 threshold=sta_retry+20이 적용된다."""
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=True, mcs="7", mcs_phy="HE")
            for i in range(40)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        # sta_retry=40 → threshold=max(50,60)=60; bucket 55% < 60 → 제외
        s = self._mcs_structured(40, {"HE": {"7": {"total": 40, "retry": 22, "retry_base": 40, "retry_pct": 55.0}}})
        result = _structured_diagnosis(s, frames, index)
        stypes = [i.get("signal_type") for i in result["sta_diags"][0]["issues"]]
        assert "mcs_hotspot" not in stypes

    def test_mcs_hotspot_low_sample_excluded(self):
        """P1-A 음성: 데이터 프레임이 30개 미만이면 retry_pct=100이어도 무의미 → 미생성."""
        frames = [
            make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                       subtype="40", retry=True, mcs="7", mcs_phy="HE")
            for i in range(5)
        ]
        index = FrameIndex(frames, SAMPLE_ROLES)
        s = self._mcs_structured(5, {"HE": {"7": {"total": 40, "retry": 5, "retry_base": 5, "retry_pct": 100.0}}})
        result = _structured_diagnosis(s, frames, index)
        stypes = [i.get("signal_type") for i in result["sta_diags"][0]["issues"]]
        assert "mcs_hotspot" not in stypes

    def test_mcs_hotspot_worst_only(self):
        """P1-A: 자격 버킷이 둘이면 retry_pct 최대 1건만, 그 버킷을 참조한다."""
        frames = (
            [make_frame(number=i + 1, epoch=2000.0 + i * 0.01, ta=STA1, ra=AP1,
                        subtype="40", retry=True, mcs="7", mcs_phy="HE") for i in range(20)]
            + [make_frame(number=100 + i, epoch=2001.0 + i * 0.01, ta=STA1, ra=AP1,
                          subtype="40", retry=True, mcs="3", mcs_phy="HE") for i in range(20)]
        )
        index = FrameIndex(frames, SAMPLE_ROLES)
        s = self._mcs_structured(5, {"HE": {
            "7": {"total": 40, "retry": 40, "retry_base": 40, "retry_pct": 100.0},
            "3": {"total": 40, "retry": 28, "retry_base": 40, "retry_pct": 70.0},
        }})
        result = _structured_diagnosis(s, frames, index)
        hot = [i for i in result["sta_diags"][0]["issues"]
               if i.get("signal_type") == "mcs_hotspot"]
        assert len(hot) == 1
        assert "MCS7" in hot[0]["msg"]  # worst(100%) 버킷

    def _cliff_structured(self, cliffs):
        return {
            "overview": {"total_frames": 2, "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {"STA1(0002)": {"retry_pct": 0}},
            "signal_cliffs": {"STA1(0002)": {"cliffs": cliffs}},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }

    def test_signal_cliff_single_large_drop_high(self):
        """P1-B: 단일 cliff라도 drop>=15면 생성, drop>=20이면 severity high."""
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, subtype="40")]
        index = FrameIndex(frames, SAMPLE_ROLES)
        s = self._cliff_structured([{"epoch": 1000.0, "drop_db": 20}])
        result = _structured_diagnosis(s, frames, index)
        cliff = [i for i in result["sta_diags"][0]["issues"]
                 if i.get("signal_type") == "signal_cliff"]
        assert len(cliff) == 1
        assert cliff[0]["severity"] == "high"  # max_drop>=20

    def test_signal_cliff_below_threshold_excluded(self):
        """P1-B 음성: 단일 cliff에 drop<15면 미생성."""
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, subtype="40")]
        index = FrameIndex(frames, SAMPLE_ROLES)
        s = self._cliff_structured([{"epoch": 1000.0, "drop_db": 10}])
        result = _structured_diagnosis(s, frames, index)
        stypes = [i.get("signal_type") for i in result["sta_diags"][0]["issues"]]
        assert "signal_cliff" not in stypes

    def test_legacy_heavy_tx_weighted(self):
        """P1-C: legacy_pct는 tx_total 가중 평균 — 작은 버킷의 높은 비율이 큰
        버킷에 희석돼 30% 미만이면 미생성(단순 평균이면 45%로 잘못 발화)."""
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1)]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": 1, "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "system_stats": {"per_bucket": [
                {"legacy_pct": 80.0, "tx_total": 1},     # 가중 분자 80
                {"legacy_pct": 10.0, "tx_total": 100},   # 가중 분자 1000 → (1080/101)≈10.7%
            ]},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        stypes = [i.get("signal_type") for i in result["issues"]]
        assert "legacy_heavy" not in stypes

    def test_mcs_hotspot_high_retry_correlation_title(self):
        """P1: high_retry + mcs_hotspot이 시간 겹치면 전용 결론 제목이 붙는다."""
        from analyzer.core.modules.causality import (
            build_correlations, SIG_MCS_HOTSPOT, SIG_HIGH_RETRY,
        )
        diag = {
            "sta_diags": [{
                "name": "STA1", "mac": STA1,
                "issues": [
                    {"signal_type": SIG_MCS_HOTSPOT, "msg": "HE MCS7 retry",
                     "severity": "high",
                     "time_window": {"start_epoch": 1000.0, "end_epoch": 1000.0},
                     "frame_refs": [1]},
                    {"signal_type": SIG_HIGH_RETRY, "msg": "retry",
                     "severity": "high",
                     "time_window": {"start_epoch": 995.0, "end_epoch": 1005.0},
                     "frame_refs": [2]},
                ],
            }],
            "issues": [],
        }
        corrs = build_correlations(diag)
        assert len(corrs) == 1
        types = {s["type"] for s in corrs[0]["signals"]}
        assert SIG_MCS_HOTSPOT in types and SIG_HIGH_RETRY in types
        assert corrs[0]["title"] != "다중 신호 동시 관찰"  # 전용 룰 매칭(generic 아님)

    def test_correlation_not_built_when_windows_disjoint(self):
        """P1 음성: 같은 STA라도 신호 윈도우가 안 겹치면 correlation 미생성."""
        from analyzer.core.modules.causality import (
            build_correlations, SIG_SIGNAL_CLIFF, SIG_HIGH_RETRY,
        )
        diag = {
            "sta_diags": [{
                "name": "STA1", "mac": STA1,
                "issues": [
                    {"signal_type": SIG_SIGNAL_CLIFF, "msg": "급강하", "severity": "high",
                     "time_window": {"start_epoch": 1000.0, "end_epoch": 1000.0},
                     "frame_refs": [1]},
                    {"signal_type": SIG_HIGH_RETRY, "msg": "retry", "severity": "high",
                     "time_window": {"start_epoch": 2000.0, "end_epoch": 2005.0},
                     "frame_refs": [2]},
                ],
            }],
            "issues": [],
        }
        assert build_correlations(diag) == []

    def test_signal_cliffs_none_does_not_crash(self):
        """구버전 result에서 signal_cliffs가 null이어도 진단이 죽지 않는다(or {} 방어)."""
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, subtype="40")]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": 1, "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {"STA1(0002)": {"retry_pct": 0}},
            "signal_cliffs": None,  # ← 직렬화 라운드트립에서 발생 가능
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)  # AttributeError 없이
        assert "sta_diags" in result

    def test_signal_cliffs_non_dict_entries_ignored(self):
        """cliffs 리스트에 dict 아닌 항목이 섞여도 무시하고 dict만 집계."""
        frames = [make_frame(number=1, epoch=1000.0, ta=STA1, ra=AP1, subtype="40")]
        index = FrameIndex(frames, SAMPLE_ROLES)
        structured = {
            "overview": {"total_frames": 1, "retry_pct": 0},
            "ping": {"stats": {"loss_pct": 0}, "losses": []},
            "roaming": {"sequences": []},
            "signal": {"stas": {"STA1(0002)": {"mac": STA1, "rssi_avg": -50}}},
            "device_stats": {"STA1(0002)": {"retry_pct": 0}},
            "signal_cliffs": {"STA1(0002)": {"cliffs": [
                "stale-not-a-dict", {"epoch": 1000.0, "drop_db": 20},
            ]}},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }
        result = _structured_diagnosis(structured, frames, index)
        sta = result["sta_diags"][0]
        # dict 1건(drop 20>=15)만 집계 → signal_cliff issue 생성
        assert any(i.get("signal_type") == "signal_cliff" for i in sta["issues"])


class TestCasefileBuilder:
    def test_casefile_window_keeps_late_reply_in_pairs(self):
        late = {"epoch": 1001.0, "status": "late", "rtt_ms": 1500.0}
        window = _filter_ping_window([late], 1000.0, 1002.0)
        assert window["full_list"] == [late]
        assert window["pairs"] == [late]
        assert window["losses"] == []

    def test_casefile_ping_parity_exact(self):
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="1",
                ta=AP1,
                ra=STA1,
            ),
            make_frame(
                number=3,
                epoch=1001.0,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="2",
                ta=STA1,
                ra=AP1,
            ),
        ]
        structured_ping = _structured_ping(frames, SAMPLE_ROLES)
        result = {
            "id": "test-analysis",
            "pcap_name": "test.pcap",
            "structured": {
                "overview": {"total_frames": 3, "retry_pct": 0},
                "ping": structured_ping,
            },
            "text_sections": [],
        }

        casefile = build_casefile(result)

        assert casefile["analysis_id"] == "test-analysis"
        assert casefile["schema_version"] == "1.0"
        assert casefile["generator_version"] == "casefile-v1"
        assert casefile["incident_id"].startswith("test-analysis:")
        assert casefile["ping"]["full_list"] == structured_ping["full_list"]
        assert casefile["ping"]["pairs"] == ping_pairs(structured_ping)
        assert casefile["ping"]["losses"] == ping_losses(structured_ping)

    def test_casefile_requires_timeout_loss(self):
        frames = [
            make_frame(
                number=1,
                epoch=1000,
                icmp_type="8",
                ip_src="10.0.0.1",
                ip_dst="10.0.0.2",
                icmp_seq="1",
                ta=STA1,
                ra=AP1,
            ),
            make_frame(
                number=2,
                epoch=1000.005,
                icmp_type="0",
                ip_src="10.0.0.2",
                ip_dst="10.0.0.1",
                icmp_seq="1",
                ta=AP1,
                ra=STA1,
            ),
        ]
        structured_ping = _structured_ping(frames, SAMPLE_ROLES)
        result = {
            "id": "test-analysis",
            "pcap_name": "test.pcap",
            "structured": {
                "overview": {"total_frames": 2, "retry_pct": 0},
                "ping": structured_ping,
                "per_second": {"timeline": []},
                "roaming": {"sequences": []},
            },
            "text_sections": [],
        }

        import pytest

        with pytest.raises(ValueError):
            build_casefile(result)


class TestLossJudgedByWiredGroundTruth:
    """손실 판정은 **유선 ground truth 1차**다.

    무선 관측 손실률은 모니터가 놓친 프레임까지 손실로 세므로 실제보다 크다 —
    실측 2시간 캡처에서 유선 0.38% vs 무선 8.24%로 **20배** 차이였고, 가중치가
    가장 큰 축(0.4)이라 건강도가 통째로 달라진다. 무선으로 판정하면 "모니터가
    나쁠수록 네트워크가 나빠 보이는" 역전이다.
    """

    def _structured(self, *, wireless_loss=8.0, gt=None, wireless_loss_items=8):
        # full_list의 손실 건수를 stats와 맞춘다(픽스처 내부 정합).
        # `wireless_loss_items=0`이면 무선이 손실을 **전혀 못 본** 상황 — 근거
        # 프레임이 없어 이슈가 드롭되는 경로를 재현한다.
        n_loss = wireless_loss_items
        # 손실 항목에는 **근거 필드**(req_num/epoch)를 담는다 — 이게 없으면
        # ping_loss_evidence가 빈 근거를 주고 이슈가 항상 드롭돼, 이슈 관련
        # 단언이 무의미하게 통과한다(실제로 그렇게 한 번 새어나갔다).
        ping = {
            "stats": {"loss_pct": wireless_loss, "req_total_raw": 100},
            "full_list": (
                [{"status": "loss", "req_num": 1000 + i, "epoch": 2000.0 + i}
                 for i in range(n_loss)]
                + [{"status": "matched", "req_num": 2000 + i, "epoch": 2100.0 + i}
                   for i in range(100 - n_loss)]
            ),
        }
        if gt is not None:
            ping["ground_truth"] = gt
        return {
            "overview": {"total_frames": 1000, "retry_pct": 0},
            "ping": ping,
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        }

    def test_wired_gt_wins_over_wireless_observation(self):
        d = _structured_diagnosis(self._structured(
            gt={"total": 41667, "ok": 41509, "ng": 158, "loss_pct": 0.38}))
        assert d["summary"]["loss_basis"] == "wired_gt"
        assert d["summary"]["loss_pct_used"] == 0.38
        # 무선 관측값은 그대로 남는다 — 두 값의 차이가 캡처 커버리지 정보다.
        assert d["summary"]["loss_pct"] == 8.0
        # 100 - 0.38*10 = 96.2 (무선이면 100 - 82.4 = 17.6)
        assert d["component_scores"]["loss"] == 96

    def test_timeout_aware_gt_names_global_metric_and_issue(self):
        """지연 응답만으로 NG가 커져도 물리적 Ping Loss라고 표시하지 않는다."""
        d = _structured_diagnosis(self._structured(
            wireless_loss=10.0,
            wireless_loss_items=10,
            gt={
                "total": 100, "ok": 90, "ng": 10, "loss_pct": 10.0,
                "late_count": 10, "unanswered_count": 0,
                "reply_timeout_sec": 1.0,
            },
        ))

        assert d["summary"]["loss_metric"] == "timeout_ng"
        assert d["component_scores"]["loss"] == 0
        issues = [i for i in d["issues"] if i.get("signal_type") == "high_loss"]
        assert len(issues) == 1
        assert "Ping Timeout/NG 10.0%" in issues[0]["msg"]
        assert "Ping Loss" not in issues[0]["msg"]

    def test_late_only_timeout_uses_late_requests_as_issue_evidence(self):
        """물리 손실 0건이어도 지연 request 프레임이 Timeout/NG의 근거가 된다."""
        structured = self._structured(
            wireless_loss=0.0,
            wireless_loss_items=0,
            gt={
                "total": 100, "ok": 90, "ng": 10, "loss_pct": 10.0,
                "late_count": 10, "unanswered_count": 0,
                "reply_timeout_sec": 1.0,
            },
        )
        structured["ping"]["full_list"] = (
            [{"status": "late", "req_num": 3000 + i, "epoch": 2200.0 + i}
             for i in range(10)]
            + [{"status": "matched", "req_num": 4000 + i, "epoch": 2300.0 + i}
               for i in range(90)]
        )

        d = _structured_diagnosis(structured)
        issues = [i for i in d["issues"] if i.get("signal_type") == "high_loss"]
        assert len(issues) == 1
        assert issues[0]["frame_refs"] == list(range(3000, 3010))
        assert issues[0]["time_window"] == {
            "start_epoch": 2200.0, "end_epoch": 2209.0,
        }

    def test_legacy_gt_keeps_physical_loss_metric_name(self):
        d = _structured_diagnosis(self._structured(
            gt={"total": 100, "ok": 90, "ng": 10, "loss_pct": 10.0},
        ))
        assert d["summary"]["loss_metric"] == "loss"

    def test_without_gt_uses_wireless(self):
        """구버전 result(ground_truth 키 없음)는 기존 동작 그대로."""
        d = _structured_diagnosis(self._structured())
        assert d["summary"]["loss_basis"] == "wireless_observed"
        assert d["summary"]["loss_pct_used"] == 8.0
        assert d["component_scores"]["loss"] == 20       # 100 - 80.0

    def test_empty_gt_population_falls_back(self):
        """total==0이면 손실률 0.0은 '손실 없음'이 아니라 **근거 없는 0**이다.

        시간창·IP 필터를 거친 뒤 남은 교환이 없다는 뜻이라, 그걸로 만점을 주면
        "필터를 좁힐수록 건강해지는" 역전이 된다.
        """
        d = _structured_diagnosis(self._structured(
            gt={"total": 0, "ok": 0, "ng": 0, "loss_pct": 0.0}))
        assert d["summary"]["loss_basis"] == "wireless_observed"
        assert d["component_scores"]["loss"] == 20

    def test_failed_gt_falls_back(self):
        d = _structured_diagnosis(self._structured(
            gt={"error": "tshark 를 찾을 수 없다", "warnings": []}))
        assert d["summary"]["loss_basis"] == "wireless_observed"

    def test_gt_reports_loss_that_wireless_missed(self):
        """반대 방향도 성립해야 한다 — 유선이 손실을 보는데 무선이 못 본 경우.

        무선 손실 항목을 **0으로 비워** 실제 상황(모니터가 그 구간을 통째로 놓침)을
        재현한다 — 픽스처에 무선 손실이 남아 있으면 이 경로를 검증하지 못한다.
        """
        d = _structured_diagnosis(self._structured(
            wireless_loss=0.0, wireless_loss_items=0,
            gt={"total": 1000, "ok": 880, "ng": 120, "loss_pct": 12.0}))
        assert d["summary"]["loss_basis"] == "wired_gt"
        assert d["summary"]["loss_pct_used"] == 12.0
        assert d["component_scores"]["loss"] == 0        # 100 - 120 → 0으로 클램프

    def test_no_wireless_evidence_drops_issue_but_keeps_verdict(self):
        """무선 근거가 없으면 이슈는 드롭되지만 **판정은 남는다**.

        "근거 없는 결론 0건"이 이 저장소의 대원칙이라 근거 프레임이 없는 이슈는
        붙이지 않는다. 대신 건강도 점수가 유선 기준으로 낮게 나오므로 판정 자체가
        사라지지는 않는다 — 사용자가 "왜 점수가 낮은지" 알 수 있는 경로는
        summary(loss_pct_used/loss_basis)와 유선 streak 이슈다.
        """
        d = _structured_diagnosis(self._structured(
            wireless_loss=0.0, wireless_loss_items=0,
            gt={"total": 1000, "ok": 880, "ng": 120, "loss_pct": 12.0}))
        assert not [i for i in d["issues"] if i.get("signal_type") == "high_loss"]
        # 판정은 남아 있어야 한다 — 점수 0 + 근거 필드로 드러난다.
        assert d["component_scores"]["loss"] == 0
        assert d["summary"]["loss_basis"] == "wired_gt"
        assert d["summary"]["loss_pct_used"] == 12.0

    def test_wireless_evidence_present_keeps_issue(self):
        """대조군 — 무선 근거가 있으면 같은 조건에서 이슈가 붙는다(드롭이 조건부임)."""
        d = _structured_diagnosis(self._structured(
            wireless_loss=12.0, wireless_loss_items=12,
            gt={"total": 1000, "ok": 880, "ng": 120, "loss_pct": 12.0}))
        loss_issues = [i for i in d["issues"] if i.get("signal_type") == "high_loss"]
        assert len(loss_issues) == 1, d["issues"]
        assert "12.0%" in loss_issues[0]["msg"] and "유선 확정" in loss_issues[0]["msg"]

    def test_no_ping_at_all_stays_unmeasurable(self):
        """ICMP도 GT도 없으면 여전히 판정 불가(None) — 만점 부풀림 금지."""
        structured = self._structured(wireless_loss=0)
        structured["ping"] = {"stats": {"loss_pct": 0}, "full_list": []}
        d = _structured_diagnosis(structured)
        assert d["summary"]["loss_basis"] is None
        assert d["summary"]["loss_pct_used"] is None
        assert d["component_scores"]["loss"] is None

    def test_issue_and_score_agree(self):
        """점수는 유선으로, 이슈는 무선으로 내면 리포트가 자기모순이 된다."""
        d = _structured_diagnosis(self._structured(
            gt={"total": 41667, "ok": 41509, "ng": 158, "loss_pct": 0.38}))
        loss_issues = [i for i in d["issues"] if i.get("category") == "Ping"]
        # 유선 확정 0.38%는 임계(5%) 미만이라 이슈가 뜨면 안 된다.
        assert not [i for i in loss_issues if "Loss" in i.get("msg", "")], loss_issues

    def test_partial_extraction_is_not_promoted(self):
        """잘린/손상 유선 pcap은 `error` 없이 **과소 계상된** 손실률을 준다.

        tshark가 일부 행만 내고 비정상 종료하면 못 읽은 요청은 애초에 모집단에
        없어 손실률이 낮게 나온다. 그걸 1차 판정으로 승격하면 건강도가 부풀고
        진짜 손실 이슈가 눌린다 — 관측 한계를 사실로 오인하는, 이 변경이 막으려는
        바로 그 실패를 반대 방향으로 반복하는 셈이다.
        """
        d = _structured_diagnosis(self._structured(gt={
            "total": 500, "ok": 499, "ng": 1, "loss_pct": 0.2,
            "extraction_partial": True,
            "warnings": ["tshark 가 exit 2 로 끝났다 — 결과가 일부일 수 있다"],
        }))
        assert d["summary"]["loss_basis"] == "wireless_observed"
        assert d["component_scores"]["loss"] == 20

    def test_legacy_gt_without_flag_is_still_used(self):
        """구버전 GT에는 extraction_partial 키가 없다 — 소급 판정할 수 없으므로
        없는 정보를 이유로 기존 동작을 바꾸지 않는다."""
        d = _structured_diagnosis(self._structured(
            gt={"total": 1000, "ok": 996, "ng": 4, "loss_pct": 0.4}))
        assert d["summary"]["loss_basis"] == "wired_gt"

    def test_wired_zero_loss_is_a_real_verdict(self):
        """유선 확정 0%는 유효한 판정이다 — 무선이 손실을 봐도 유선이 무결하면 만점."""
        d = _structured_diagnosis(self._structured(
            wireless_loss=8.0,
            gt={"total": 20000, "ok": 20000, "ng": 0, "loss_pct": 0.0}))
        assert d["summary"]["loss_basis"] == "wired_gt"
        assert d["summary"]["loss_pct_used"] == 0.0
        assert d["component_scores"]["loss"] == 100


class TestLossBasisConsistency:
    """`loss_pct_used`와 `loss_basis`는 **항상 함께** 유효하거나 함께 비어야 한다.

    한쪽만 있으면 리포트·AI가 "무선으로 판정했는데 값은 없음" 같은 모순 상태를
    읽는다. `ping_stats.get("loss_pct", 0)`은 키가 있고 값이 None이면 0이 아니라
    None을 준다 — 이 저장소가 두 번 당한 함정이라 방어한다.
    """

    def _diag(self, stats):
        return _structured_diagnosis({
            "overview": {"total_frames": 1000, "retry_pct": 0},
            "ping": {"stats": stats, "full_list": [{"status": "loss", "req_num": 1,
                                                    "epoch": 100.0}]},
            "roaming": {"sequences": []},
            "signal": {"stas": {}},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
        })

    def test_null_wireless_loss_does_not_claim_a_basis(self):
        d = self._diag({"loss_pct": None, "req_total_raw": 100})
        assert d["summary"]["loss_pct_used"] is None
        assert d["summary"]["loss_basis"] is None, "값 없이 근거만 주장하면 안 된다"
        assert d["component_scores"]["loss"] is None

    def test_numeric_wireless_loss_claims_basis(self):
        d = self._diag({"loss_pct": 3.0, "req_total_raw": 100})
        assert d["summary"]["loss_pct_used"] == 3.0
        assert d["summary"]["loss_basis"] == "wireless_observed"

    def test_used_and_basis_are_paired_in_every_case(self):
        """어떤 입력이든 둘 다 있거나 둘 다 없어야 한다."""
        for stats in ({"loss_pct": None}, {"loss_pct": 0}, {"loss_pct": 12.5},
                      {}, {"loss_pct": True}):
            s = self._diag(stats)["summary"]
            assert (s["loss_pct_used"] is None) == (s["loss_basis"] is None), stats
