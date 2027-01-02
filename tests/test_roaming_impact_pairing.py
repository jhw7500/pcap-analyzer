"""9번 로밍 영향 분석이 canonical pairing과 같은 이벤트를 쓰는지 검증."""

import inspect

import pytest

from tests.conftest import AP1, SAMPLE_ROLES, STA1, STA2, make_frame

from analyzer.core.modules import roaming_impact
from analyzer.core.modules.roaming import pair_roaming_sequences


ROLES = {
    STA1: {"role": "STA", "name": "STA1"},
    AP1: {"role": "AP", "name": "AP1"},
}


def _auth(number, epoch):
    return make_frame(number=number, epoch=epoch, subtype="11", ta=STA1, ra=AP1)


def _reassoc(number, epoch, *, retry=False):
    return make_frame(
        number=number, epoch=epoch, subtype="2", ta=STA1, ra=AP1, retry=retry
    )


def test_impact_count_matches_canonical_pairing_with_reassoc_retries():
    frames = [
        _auth(1, 1000.000),
        _reassoc(2, 1000.005, retry=True),
        _reassoc(3, 1000.009),       # 스니퍼 순서 역전 사본
        _reassoc(4, 1000.159),       # 같은 로밍의 새-seq association 재시도
        _auth(5, 1010.000),
        _reassoc(6, 1010.006),
    ]
    expected = pair_roaming_sequences(frames, {STA1})
    events = roaming_impact._find_roaming_events(frames, ROLES)

    assert len(expected) == len(events) == 2
    assert [event["assoc_frame"].number for event in events] == [2, 6]
    section = roaming_impact.analyze(frames, ROLES)
    assert section.summary.startswith("로밍 2건")
    assert section.lines[0].startswith("총 2건")


def test_impact_keeps_genuinely_unmeasurable_roam_and_renders_safely():
    frames = [_reassoc(1, 1000.000)]
    events = roaming_impact._find_roaming_events(frames, ROLES)
    assert len(events) == 1
    assert events[0]["auth_frame"] is None
    assert events[0]["handshake_ms"] is None

    section = roaming_impact.analyze(frames, ROLES)
    assert "Auth 미포착" in "\n".join(section.lines)
    assert section.summary.startswith("로밍 1건")


def test_impact_detection_rule_is_not_reimplemented():
    """독자 Auth 맵을 되살리면 4번/9번 로밍 건수가 다시 갈라진다."""
    source = inspect.getsource(roaming_impact._find_roaming_events)
    assert "pair_roaming_sequences" in source
    assert "auth_by_sta" not in source


# --- 로밍 전후 ping -----------------------------------------------------------

PC_IP, STA1_IP, STA2_IP = "10.0.0.9", "10.0.0.1", "10.0.0.2"


def _ping(number, epoch, seq, *, reply_after=None, sta=STA1, sta_ip=STA1_IP, retry=False):
    """유선 PC → AP → STA 요청 한 건과(있으면) 그 응답."""
    common = dict(icmp_ident="1", icmp_seq=str(seq))
    out = [make_frame(number=number, epoch=epoch, ta=AP1, ra=sta, ip_src=PC_IP,
                      ip_dst=sta_ip, icmp_type="8", retry=retry, **common)]
    if reply_after is not None:
        out.append(make_frame(number=number + 1, epoch=epoch + reply_after, ta=sta, ra=AP1,
                              ip_src=sta_ip, ip_dst=PC_IP, icmp_type="0", **common))
    return out


def _roam(number, epoch, sta=STA1):
    return [
        make_frame(number=number, epoch=epoch, subtype="11", ta=sta, ra=AP1),
        make_frame(number=number + 1, epoch=epoch + 0.005, subtype="2", ta=sta, ra=AP1),
    ]


def _impact(frames, with_index):
    from analyzer.core.indexer import FrameIndex

    frames = sorted(frames, key=lambda f: f.epoch)
    index = FrameIndex(frames, SAMPLE_ROLES) if with_index else None
    section = roaming_impact.analyze(frames, SAMPLE_ROLES, index)
    return [line for line in section.lines if "Ping:" in line], section


@pytest.mark.parametrize("with_index", [True, False])
def test_every_lost_ping_around_roaming_is_counted(with_index):
    """같은 상대에게 보낸 뒤 요청이 앞선 손실을 덮어쓰면 안 된다."""
    frames = _roam(1, 1000.0) + _ping(10, 999.0, 1, reply_after=0.01)
    for i in range(5):
        frames += _ping(20 + i, 1000.1 + i * 0.1, 2 + i)
    frames += _ping(40, 1001.0, 7, reply_after=0.01)
    [line], section = _impact(frames, with_index)

    assert "성공 2, LOSS 5건" in line
    assert section.summary == "로밍 1건, 문제 1건"


def test_retransmitted_request_is_one_loss():
    frames = (_roam(1, 1000.0) + _ping(10, 999.0, 1, reply_after=0.01)
              + _ping(20, 1000.1, 2) + _ping(21, 1000.11, 2, retry=True))
    [line], _ = _impact(frames, True)
    assert "LOSS 1건" in line


def test_late_reply_is_reported_apart_from_loss():
    """응답 제한(1초)을 넘긴 응답은 손실이 아니지만 로밍의 영향으로 드러나야 한다."""
    frames = (_roam(1, 1000.0) + _ping(10, 999.0, 1, reply_after=0.01)
              + _ping(20, 1000.1, 2, reply_after=2.5))
    [line], section = _impact(frames, True)
    assert "성공 2 (지연 응답 1건), 손실 없음" in line
    assert section.summary == "로밍 1건, 문제 1건"


@pytest.mark.parametrize("timeout, reply_after, expected", [
    (5.0, 2.5, "성공 2, 손실 없음"),               # 기본 1초라면 지연으로 셀 응답
    (0.2, 0.5, "성공 2 (지연 응답 1건), 손실 없음"),  # 기본 1초라면 정상으로 셀 응답
])
def test_late_reply_follows_the_configured_timeout(timeout, reply_after, expected):
    """업로드 때 정한 응답 제한을 ping 섹션과 똑같이 쓴다."""
    from analyzer.core.indexer import FrameIndex

    frames = sorted(
        _roam(1, 1000.0) + _ping(10, 999.0, 1, reply_after=0.01)
        + _ping(20, 1000.1, 2, reply_after=reply_after), key=lambda f: f.epoch)
    index = FrameIndex(frames, SAMPLE_ROLES, analysis_context={"ping_timeout_sec": timeout})
    section = roaming_impact.analyze(frames, SAMPLE_ROLES, index)

    [line] = [x for x in section.lines if "Ping:" in x]
    assert expected in line


def test_one_way_capture_is_not_called_loss():
    """응답 방향이 하나도 안 잡힌 흐름은 잃었는지 알 수 없다."""
    frames = _roam(1, 1000.0) + _ping(10, 999.9, 1) + _ping(20, 1000.1, 2)
    [line], section = _impact(frames, True)
    assert "측정 불가" in line and "LOSS" not in line
    assert section.summary == "로밍 1건, 문제 0건"


def test_other_stations_loss_is_not_blamed_on_this_roaming():
    frames = _roam(1, 1000.0) + _ping(10, 999.0, 1, reply_after=0.01)
    frames += _ping(20, 999.0, 1, reply_after=0.01, sta=STA2, sta_ip=STA2_IP)
    frames += _ping(30, 1000.1, 2, sta=STA2, sta_ip=STA2_IP)
    [line], _ = _impact(frames, True)
    assert "성공 1, 손실 없음" in line


def test_loss_between_two_stations_belongs_to_both():
    """STA1→AP→STA2 중계는 첫 구간 프레임만 남지만 STA2의 로밍도 이 ping을 끊는다."""
    def relay(number, epoch, seq):
        kw = dict(ip_src=STA1_IP, ip_dst=STA2_IP, icmp_type="8", icmp_ident="1",
                  icmp_seq=str(seq))
        return [make_frame(number=number, epoch=epoch, ta=STA1, ra=AP1, **kw),
                make_frame(number=number + 1, epoch=epoch + 0.001, ta=AP1, ra=STA2, **kw)]

    reply = make_frame(number=12, epoch=999.01, ta=STA2, ra=AP1, ip_src=STA2_IP,
                       ip_dst=STA1_IP, icmp_type="0", icmp_ident="1", icmp_seq="1")
    frames = _roam(1, 1000.0, sta=STA2) + relay(10, 999.0, 1) + [reply] + relay(20, 1000.1, 2)
    [line], _ = _impact(frames, True)
    assert "LOSS 1건" in line


# --- 손실 원인의 로밍 귀속(10번 섹션) -----------------------------------------


def _loss_cause(frames, with_index):
    from analyzer.core.indexer import FrameIndex
    from analyzer.core.modules import ping_loss

    frames = sorted(frames, key=lambda f: f.epoch)
    index = FrameIndex(frames, SAMPLE_ROLES) if with_index else None
    return "\n".join(ping_loss.analyze(frames, SAMPLE_ROLES, index).lines)


@pytest.mark.parametrize("with_index", [True, False])
@pytest.mark.parametrize("roamer, blamed", [(STA1, True), (STA2, False)])
def test_loss_cause_uses_only_the_pinged_stations_roaming(with_index, roamer, blamed):
    frames = (_ping(10, 999.0, 1, reply_after=0.01) + _ping(20, 1000.1, 2)
              + _roam(30, 1000.2, sta=roamer))
    assert ("로밍 중" in _loss_cause(frames, with_index)) is blamed


def test_farther_own_roaming_wins_over_nearer_foreign_one():
    """가장 가까운 로밍이 남의 것이면 건너뛰고 그 STA의 로밍을 찾는다."""
    frames = (_ping(10, 999.0, 1, reply_after=0.01) + _ping(20, 1000.1, 2)
              + _roam(30, 1000.2, sta=STA2) + _roam(40, 1001.5, sta=STA1))
    assert "로밍 중 (#40" in _loss_cause(frames, True)


@pytest.mark.parametrize("bssid, blamed", [(AP1, True), ("aa:bb:cc:00:00:99", False)])
def test_broadcast_deauth_counts_only_from_the_same_bssid(bssid, blamed):
    deauth = make_frame(number=30, epoch=1000.15, subtype="12", ta=bssid,
                        ra="ff:ff:ff:ff:ff:ff", bssid=bssid)
    frames = _ping(10, 999.0, 1, reply_after=0.01) + _ping(20, 1000.1, 2) + [deauth]
    assert ("로밍 중" in _loss_cause(frames, True)) is blamed


def test_gap_in_one_way_capture_is_shown_beside_the_roaming_but_not_as_loss():
    frames = (_ping(10, 995.0, 1) + _ping(11, 996.0, 2) + _ping(12, 1006.0, 12)
              + _roam(1, 1001.0))
    [line], section = _impact(frames, True)
    # 로밍 ±3초(998~1004초)에 보냈을 4~10번 — 잃었는지 캡처가 놓쳤는지는 모른다.
    assert "측정 불가 (요청이나 응답 한쪽만 잡힘, 잡히지 않은 번호 7건)" in line
    assert "LOSS" not in line and section.summary == "로밍 1건, 문제 0건"


def test_gap_is_shown_even_when_another_ping_was_answered():
    """응답까지 잡힌 ping만 보고 "손실 없음"으로 끝내면 재지 못한 번호가 사라진다."""
    one_way = dict(sta_ip="192.0.2.99")
    frames = (_ping(10, 995.0, 1, **one_way) + _ping(11, 996.0, 2, **one_way) + _ping(12, 1006.0, 12, **one_way)
              + _ping(20, 1000.5, 1, reply_after=0.01) + _roam(1, 1001.0))
    [line], section = _impact(frames, True)
    assert "성공 1, 손실 없음 / 다른 ping은 측정 불가 (요청이나 응답 한쪽만 잡힘, 잡히지 않은 번호 7건)" in line
    assert section.summary == "로밍 1건, 문제 0건"


@pytest.mark.parametrize("with_index", [True, False])
@pytest.mark.parametrize("noisy, blamed", [(STA1, True), (STA2, False)])
def test_loss_cause_uses_only_the_pinged_stations_retries(with_index, noisy, blamed):
    """로밍만 좁히면 원인이 다른 장치의 재전송으로 옮겨 갈 뿐이다."""
    frames = _ping(10, 999.0, 1, reply_after=0.01) + _ping(20, 1000.1, 2)
    frames += [make_frame(number=50 + i, epoch=1000.2 + i * 0.01, ta=noisy, ra=AP1, retry=True)
               for i in range(20)]
    assert ("Retry 폭증" in _loss_cause(frames, with_index)) is blamed
