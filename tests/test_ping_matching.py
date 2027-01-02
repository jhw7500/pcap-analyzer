"""build_ping_matches 손실 분류 단위 테스트.

핵심 회귀 보호 (PR #10 ping loss 교정):
- fully_unobserved(request도 reply도 캡처되지 않은 seq 갭)는 캡처 누락과 무선 손실을
  구분할 수 없으므로 손실로 카운트하지 않는다 — 별도 카운트로만 보존.
- reply_missing(req는 보였는데 같은 seq의 reply가 캡처 어디에도 없음)은 확정 손실로 센다.
"""
from analyzer.core.ping_matching import build_ping_matches
from analyzer.core.ping_matching import ping_losses, ping_pairs, split_echoes
from tests.conftest import AP1, SAMPLE_ROLES, STA1, make_frame

STA_IP = "10.0.0.1"
DST_IP = "10.0.0.2"
IDENT = "100"


def _req(seq, epoch, number):
    return make_frame(number=number, epoch=epoch, ip_src=STA_IP, ip_dst=DST_IP,
                      icmp_type="8", icmp_seq=str(seq), icmp_ident=IDENT)


def _reply(seq, epoch, number):
    return make_frame(number=number, epoch=epoch, ip_src=DST_IP, ip_dst=STA_IP,
                      icmp_type="0", icmp_seq=str(seq), icmp_ident=IDENT)


class TestReplyTimeoutClassification:
    def test_exact_boundary_is_on_time_and_after_boundary_is_late(self):
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1001.0, 2),
            _req(2, 1002.0, 3), _reply(2, 1003.001, 4),
        ]
        result = build_ping_matches(frames, {}, reply_timeout_sec=1.0)

        assert [p["status"] for p in result["pairs"]] == ["matched", "late"]
        assert result["stats"]["on_time_count"] == 1
        assert result["stats"]["late_count"] == 1
        assert result["stats"]["timeout_count"] == 1
        assert result["stats"]["timeout_pct"] == 50.0
        assert result["stats"]["loss_count"] == 0

    def test_late_reply_remains_a_pair_not_a_loss(self):
        result = build_ping_matches(
            [_req(1, 1000.0, 1), _reply(1, 1002.0, 2)],
            {},
            reply_timeout_sec=1.0,
        )
        stripped = {k: v for k, v in result.items() if k not in ("pairs", "losses")}
        assert ping_pairs(stripped)[0]["status"] == "late"
        assert ping_losses(stripped) == []

    def test_invalid_timeout_is_rejected(self):
        import pytest

        for value in (0, -1, 31, float("nan"), float("inf")):
            with pytest.raises(ValueError, match="Ping timeout"):
                build_ping_matches([], {}, reply_timeout_sec=value)


class TestFullyUnobservedExcluded:
    def test_seq_gap_both_missing_not_counted_as_loss(self):
        # req/reply seq 1,2,5 (양쪽 관측). seq 3,4는 양쪽 미관측 → fully_unobserved.
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.5, 2),
            _req(2, 1001.0, 3), _reply(2, 1001.5, 4),
            _req(5, 1004.0, 5), _reply(5, 1004.5, 6),
        ]
        result = build_ping_matches(frames, {})
        stats = result["stats"]
        # seq 3,4는 손실에 포함되지 않는다.
        assert result["losses"] == []
        assert stats["loss_count"] == 0
        assert stats["loss_pct"] == 0
        # 별도 카운트로는 보존 (seq 3,4 = 2건), 검증된 사이클은 3건.
        assert stats["fully_unobserved"] == 2
        assert stats["verified_cycle"] == 3

    def test_no_loss_gap_entry_leaks_into_full_list(self):
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.5, 2),
            _req(4, 1003.0, 3), _reply(4, 1003.5, 4),
        ]
        result = build_ping_matches(frames, {})
        # seq 2,3(양쪽 미관측)이 loss_gap entry로 full_list/losses에 새어들지 않는다.
        statuses = {e["status"] for e in result["full_list"]}
        assert "loss_gap" not in statuses
        assert result["losses"] == []


class TestReplyMissingStillLoss:
    def test_request_without_reply_is_confirmed_loss(self):
        # req seq 1,2,3 / reply seq 1,2 → seq 3은 reply_missing = 확정 손실.
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.5, 2),
            _req(2, 1001.0, 3), _reply(2, 1001.5, 4),
            _req(3, 1002.0, 5),  # reply 없음
        ]
        result = build_ping_matches(frames, {})
        stats = result["stats"]
        assert stats["loss_count"] == 1
        assert stats["loss_pct"] > 0
        assert stats["reply_missing"] == 1
        loss_seqs = {e["seq"] for e in result["losses"]}
        assert "3" in loss_seqs


class TestLossesFullListLockstep:
    def test_losses_are_full_list_loss_subsequence_same_objects(self):
        """losses == full_list의 loss 필터 부분수열 (동일 객체·동일 순서).

        프론트 클릭 내비(static/js/charts.js)가 losses[i] ↔ full_list 인덱스
        조인을 이 불변식(원자적 동시 append + 독립 안정 정렬)에 의존한다
        (PR #26). 개수는 같고 순서만 어긋나는 변경은 프론트 가드를 통과해
        조용한 오점프를 만들므로 여기서 순서·정체성까지 고정한다.
        """
        # 동률 epoch 손실 2건(seq 3, 4)을 포함해 안정 정렬 타이 케이스까지 커버.
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.5, 2),
            _req(3, 1002.0, 5),                # 손실 ①
            _req(2, 1001.0, 3), _reply(2, 1001.5, 4),
            _req(4, 1002.0, 6),                # 손실 ② — ①과 동일 epoch (타이)
        ]
        result = build_ping_matches(frames, {})
        loss_sub = [e for e in result["full_list"]
                    if e["status"] in ("loss", "loss_gap")]
        assert len(result["losses"]) == 2
        assert len(loss_sub) == len(result["losses"])
        # 같은 순서의 같은 객체여야 한다 — 값 비교가 아니라 정체성 비교.
        assert all(a is b for a, b in zip(loss_sub, result["losses"]))


class TestPairsLossesDerivation:
    """pairs/losses는 결과 JSON에서 제거되고 full_list에서 파생된다.

    full_list와 같은 entry 객체를 담은 부분수열이라 JSON에서만 완전 중복이었다
    (2시간 캡처 실측: structured.ping 32.8MB의 절반). 파생 규칙이 원래
    부분수열과 정확히 같아야 프론트 클릭 내비(lossFlIdx ↔ losses 조인)가
    유지된다.
    """

    def _frames(self):
        # 매칭 2건 + 확정 손실 2건(동일 epoch 타이 포함)
        return [
            _req(1, 1000.0, 1), _reply(1, 1000.5, 2),
            _req(3, 1002.0, 5),                # 손실 ①
            _req(2, 1001.0, 3), _reply(2, 1001.5, 4),
            _req(4, 1002.0, 6),                # 손실 ② — ①과 동일 epoch
        ]

    def test_derivation_reproduces_original_subsequences(self):
        result = build_ping_matches(self._frames(), {})
        stripped = {k: v for k, v in result.items() if k not in ("pairs", "losses")}
        # 값·순서 모두 원본과 동일해야 한다 (동일 epoch 타이 포함).
        assert ping_pairs(stripped) == result["pairs"]
        assert ping_losses(stripped) == result["losses"]

    def test_structured_ping_omits_duplicate_keys(self):
        from analyzer.web.structured import _structured_ping

        ping = _structured_ping(self._frames(), {})
        assert "pairs" not in ping
        assert "losses" not in ping
        assert ping["full_list"]          # 원본은 남아 있다
        # 파생값이 stats와 정합해야 한다 (stats는 제거 전 pairs/losses로 계산됨).
        assert len(ping_losses(ping)) == ping["stats"]["loss_count"]

    def test_legacy_result_uses_stored_keys(self):
        # 구버전 result(두 키 보존)는 저장된 값을 그대로 쓴다 —
        # serialized-result-backward-compat.
        legacy = {"full_list": [{"status": "matched"}], "pairs": [{"stored": True}],
                  "losses": [{"stored": True}]}
        assert ping_pairs(legacy) == [{"stored": True}]
        assert ping_losses(legacy) == [{"stored": True}]

    def test_empty_and_malformed_entries(self):
        assert ping_pairs({}) == []
        assert ping_losses({}) == []
        # dict 아닌 항목(직렬화 잔재)이 섞여도 터지지 않는다.
        junk = {"full_list": [None, "x", {"status": "loss"}]}
        assert ping_losses(junk) == [{"status": "loss"}]

    def test_loss_gap_counts_as_loss(self):
        d = {"full_list": [{"status": "loss_gap"}, {"status": "matched"}]}
        assert ping_losses(d) == [{"status": "loss_gap"}]
        assert ping_pairs(d) == [{"status": "matched"}]


class TestStatusVocabularyIsShared:
    """`status` 어휘는 생성부와 파생부가 **같은 상수**를 써야 한다.

    pairs/losses는 결과 JSON에서 빠지고 full_list의 status로 파생되므로
    (`ping_pairs`/`ping_losses`), 생성부가 리터럴을 쓰면 한쪽만 바뀌었을 때
    **예외도 로그도 없이 빈 목록**이 된다 — ping 근거가 통째로 사라진다.
    """

    def test_producer_uses_the_shared_constants(self):
        import inspect

        from analyzer.core import ping_matching as pm

        src = inspect.getsource(pm.build_ping_matches)
        src += inspect.getsource(pm._entry_from_frame)
        for literal in (
            '"matched"', "'matched'", '"late"', "'late'", '"loss"', "'loss'"
        ):
            assert literal not in src, f"생성부에 리터럴 {literal}이 남아 있다"

    def test_renaming_the_constant_is_caught(self):
        """상수를 바꾸면 파생이 즉시 어긋나는지 — 계약이 살아 있는지 확인."""
        from unittest.mock import patch

        from analyzer.core import ping_matching as pm

        ping = {"full_list": [{"status": pm.MATCHED_STATUS}, {"status": pm.LOSS_STATUS}]}
        assert len(pm.ping_pairs(ping)) == 1
        with patch.object(pm, "MATCHED_STATUS", "renamed"):
            assert pm.ping_pairs(ping) == []


OTHER_IP = "10.0.0.3"


def _packed(number, epoch, packets, **kw):
    """한 프레임(A-MSDU)에 묶인 IP 패킷들 — tshark 4.4.9의 쉼표 출력 형태 그대로.

    packets: (src, dst, proto, icmp_type, ident, seq). ICMP가 아니면 뒤 셋은 생략한다.
    tshark는 IP 필드를 패킷 수만큼, ICMP 필드를 ICMP 패킷 수만큼만 이어 붙인다.
    """
    icmp = [p[3:] for p in packets if len(p) > 3]
    return make_frame(
        number=number, epoch=epoch,
        ip_src=",".join(p[0] for p in packets), ip_dst=",".join(p[1] for p in packets),
        ip_proto=",".join(p[2] for p in packets),
        icmp_type=",".join(i[0] for i in icmp), icmp_ident=",".join(i[1] for i in icmp),
        icmp_seq=",".join(i[2] for i in icmp), **kw,
    )


def _echo(seq, *, src=STA_IP, dst=DST_IP, kind="8"):
    return (src, dst, "1", kind, IDENT, str(seq))


def _tcp(src=STA_IP, dst=DST_IP):
    return (src, dst, "6")


class TestAggregatedEchoes:
    """A-MSDU로 묶인 ping — 한 프레임에 IP 패킷이 여럿이면 tshark가 쉼표로 잇는다."""

    def test_echo_packed_with_tcp_stays_in_its_flow(self):
        """TCP와 묶인 요청이 별도 흐름이 되면, 그 흐름의 번호 빈칸이 가짜 손실이 된다."""
        frames = []
        for seq in range(1, 10):
            t = 1000.0 + seq
            if seq % 4 == 1:  # 1, 5, 9번 요청만 TCP와 묶인다
                frames.append(_packed(seq * 10, t, [_echo(seq), _tcp()]))
            else:
                frames.append(_req(seq, t, seq * 10))
            frames.append(_reply(seq, t + 0.01, seq * 10 + 1))
        result = build_ping_matches(frames, {})

        assert result["losses"] == []
        assert len(result["pairs"]) == 9
        assert result["stats"]["capture_mode"] == "bidirectional"

    def test_two_echoes_in_one_frame_are_both_counted(self):
        frames = [
            _req(1, 1000.0, 1),
            _packed(2, 1001.0, [_echo(2), _echo(3)]),
            _req(4, 1002.0, 3),
        ]
        stats = build_ping_matches(frames, {})["stats"]

        assert stats["req_total_raw"] == 4
        assert stats["seq_gap_losses"] == 0

    def test_address_follows_packet_order_not_first_value(self):
        """다른 장치의 TCP가 앞에 묶이면 첫 주소는 ping의 주소가 아니다."""
        frame = _packed(1, 1000.0, [_tcp(src=OTHER_IP), _echo(7)])
        [echo] = split_echoes([frame])

        assert (echo.ip_src, echo.ip_dst, echo.icmp_seq) == (STA_IP, DST_IP, "7")
        assert echo.number == 1
        assert frame.ip_src == f"{OTHER_IP},{STA_IP}"  # 원본은 그대로 둔다

    def test_request_and_reply_in_one_frame_are_separated(self):
        frame = _packed(1, 1000.0, [_echo(9), _echo(3, src=OTHER_IP, kind="0")])
        request, reply = split_echoes([frame])

        assert request.is_icmp_request and request.icmp_seq == "9"
        assert reply.is_icmp_reply and (reply.ip_src, reply.icmp_seq) == (OTHER_IP, "3")

    def test_ping_quoted_in_icmp_error_is_not_a_new_ping(self):
        """Destination Unreachable은 원래 ping을 안에 싣는다(tshark 출력 "3,8")."""
        error = make_frame(
            number=1, epoch=1000.0, ip_src=f"{OTHER_IP},{STA_IP}",
            ip_dst=f"{STA_IP},{DST_IP}", ip_proto="1,1",
            icmp_type="3,8", icmp_ident=IDENT, icmp_seq="5",
        )
        assert list(split_echoes([error])) == []

    def test_unknown_owner_is_skipped_instead_of_guessed(self):
        """주소가 여럿인데 패킷 순서를 모르면 어느 장치의 ping인지 지어내지 않는다."""
        frame = make_frame(
            number=1, epoch=1000.0, ip_src=f"{OTHER_IP},{STA_IP}",
            ip_dst=f"{DST_IP},{DST_IP}", ip_proto="",
            icmp_type="8", icmp_ident=IDENT, icmp_seq="5",
        )
        assert list(split_echoes([frame])) == []

    def test_same_address_needs_no_packet_order(self):
        frame = make_frame(
            number=1, epoch=1000.0, ip_src=f"{STA_IP},{STA_IP}",
            ip_dst=f"{DST_IP},{DST_IP}", ip_proto="",
            icmp_type="8", icmp_ident=IDENT, icmp_seq="5",
        )
        [echo] = split_echoes([frame])
        assert (echo.ip_src, echo.ip_dst) == (STA_IP, DST_IP)

    def test_plain_frames_pass_through_as_the_same_object(self):
        request, other = _req(1, 1000.0, 1), make_frame(number=2, epoch=1000.1)
        assert [id(e) for e in split_echoes([request, other])] == [id(request)]

    def test_ping_loss_rows_name_one_device(self):
        """손실 표와 장치별 구간은 쉼표로 이어진 주소가 아니라 그 ping의 주소를 쓴다."""
        from analyzer.core.modules import ping_loss

        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.01, 2),
            _packed(3, 1001.0, [_tcp(src=OTHER_IP), _echo(2), _echo(3)]),
            _req(4, 1002.0, 4), _reply(4, 1002.01, 5),
        ]
        losses = ping_loss._find_losses(frames, build_ping_matches(frames, {}))

        assert [(f.ip_src, f.icmp_seq) for f in losses] == [(STA_IP, "2"), (STA_IP, "3")]

    def test_packed_loss_keeps_its_own_flow(self):
        """한 프레임에 번호가 같은 두 흐름이 묶여도 잃은 쪽의 ping을 고른다."""
        from analyzer.core.modules import ping_loss

        other = (STA_IP, OTHER_IP, "1", "8", "200", "2")
        frames = [
            _req(1, 1000.0, 1), _reply(1, 1000.01, 2),
            _packed(3, 1001.0, [_echo(2), other]),
            make_frame(number=4, epoch=1001.01, ip_src=OTHER_IP, ip_dst=STA_IP,
                       icmp_type="0", icmp_ident="200", icmp_seq="2"),
        ]
        losses = ping_loss._find_losses(frames, build_ping_matches(frames, {}))

        assert [(f.ip_dst, f.icmp_ident, f.icmp_seq) for f in losses] == [(DST_IP, IDENT, "2")]

    def test_sta_diagnosis_separates_sessions_with_the_same_number(self):
        """같은 상대에게 ping 두 개를 돌리면 번호가 겹친다. 한쪽의 응답이 다른 쪽 손실을 가리면 안 된다."""
        from analyzer.core.modules import diagnosis

        def session(ident, seq, epoch, number, kind="8"):
            src, dst = (STA_IP, DST_IP) if kind == "8" else (DST_IP, STA_IP)
            return make_frame(number=number, epoch=epoch, ip_src=src, ip_dst=dst,
                              icmp_type=kind, icmp_ident=ident, icmp_seq=str(seq))

        frames = [session("100", 1, 1000.0, 1), session("100", 1, 1000.01, 2, "0"),
                  session("200", 1, 1000.02, 3), session("200", 1, 1000.03, 4, "0"),
                  session("100", 2, 1001.0, 5), session("100", 2, 1001.01, 6, "0"),
                  session("200", 2, 1001.02, 7)]
        outcome = diagnosis._ping_outcome_sets(frames, SAMPLE_ROLES)
        diags, *_ = diagnosis._diagnose_sta(frames, STA1, *outcome)

        assert any("Ping Loss 1/4" in d.message for d in diags), [d.message for d in diags]

    def test_sta_diagnosis_counts_packed_losses(self):
        from analyzer.core.modules import diagnosis

        frames = [_req(1, 1000.0, 1), _reply(1, 1000.01, 2),
                  _packed(3, 1001.0, [_echo(2), _echo(3)])]
        outcome = diagnosis._ping_outcome_sets(frames, SAMPLE_ROLES)
        diags, *_ = diagnosis._diagnose_sta(frames, STA1, *outcome)

        assert any("Ping Loss 2/3" in d.message for d in diags), [d.message for d in diags]

    def test_wired_target_maps_to_sta_through_packed_ping(self):
        from analyzer.web.structured import _sender_sta_macs_by_target

        frames = [_packed(1, 1000.0, [_tcp(src=OTHER_IP), _echo(1)], ta=AP1, ra=STA1)]
        mapping = _sender_sta_macs_by_target(frames, STA_IP, {AP1}, {DST_IP: {}})
        assert mapping == {DST_IP: {STA1}}


class TestGapLossTime:
    """한 방향만 잡힌 흐름의 번호 빈칸 — 언제 잃었는지는 앞뒤 관측 사이에서 추정한다."""

    def test_missing_pings_are_spread_over_the_outage(self):
        """전부 끊기기 직전 시각에 몰아 두면 끊긴 동안의 로밍과 겹치지 않는다."""
        frames = [_req(1, 1000.0, 1), _req(2, 1001.0, 2), _req(12, 1011.0, 3)]
        losses = build_ping_matches(frames, {})["losses"]

        assert [x["seq"] for x in losses] == [str(n) for n in range(3, 12)]
        assert [round(x["epoch"], 3) for x in losses] == [1000.0 + n - 1 for n in range(3, 12)]
        assert {x["anchor_num"] for x in losses} == {2}

    def test_shown_time_follows_the_estimated_time(self):
        """표의 시각이 직전 프레임에 남으면 차트·지속 시간과 어긋난다."""
        from analyzer.core.merge import _format_corrected_timestamp
        from analyzer.web.structured import _ping_loss_streaks

        frames = [_req(2, 1001.0, 1), _req(12, 1011.0, 2)]
        for f in frames:
            f.timestamp = _format_corrected_timestamp(f.epoch)
        ping = build_ping_matches(frames, {})
        shown = [x["req_time"][6:] for x in ping["losses"]]
        assert shown == [f"{n:02d}.000000" for n in range(42, 51)]

        [streak] = _ping_loss_streaks(ping["full_list"])
        assert (streak["start_time"][6:], streak["end_time"][6:]) == ("42.000000", "50.000000")
        assert streak["duration_sec"] == 8.0

    def test_out_of_order_numbers_keep_the_previous_observation(self):
        """번호는 크지만 시각이 앞선 프레임은 구간의 끝이 될 수 없다."""
        frames = [_req(5, 1000.0, 1), _req(1, 1010.0, 2), _req(2, 1011.0, 3)]
        losses = build_ping_matches(frames, {})["losses"]
        assert [(x["seq"], x["epoch"]) for x in losses] == [("3", 1011.0), ("4", 1011.0)]
