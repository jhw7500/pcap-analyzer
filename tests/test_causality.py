"""causality 모듈 단위 테스트 — 시간 윈도우가 겹치는 single-signal issue를
종합 correlation으로 묶고 confidence를 산출하는 로직 검증.
"""
from analyzer.core.modules.causality import (
    SIG_WEAK_RSSI,
    SIG_HIGH_RETRY,
    SIG_SLOW_ROAMING,
    SIG_HIGH_LOSS,
    build_correlations,
    _overlap_ratio,
    _confidence,
    _cluster_signals,
    _collect_signals,
    _attach_network_signals,
    _window_union,
    _explanation_for,
)


def _make_issue(signal_type, start, end, refs, msg="msg", severity="medium"):
    return {
        "severity": severity,
        "msg": msg,
        "action": "...",
        "signal_type": signal_type,
        "time_window": {"start_epoch": start, "end_epoch": end},
        "frame_refs": list(refs),
    }


def _diag(stas):
    """stas = [(name, mac, [issue, ...]), ...]"""
    return {
        "sta_diags": [
            {"name": name, "mac": mac, "issues": issues}
            for name, mac, issues in stas
        ]
    }


# ── _overlap_ratio ────────────────────────────────────────────────────────

def test_overlap_full_inside_smaller():
    """작은 윈도우가 큰 윈도우 안에 완전 포함 → 1.0."""
    w1 = {"start_epoch": 100.0, "end_epoch": 110.0}   # 10s
    w2 = {"start_epoch": 90.0,  "end_epoch": 130.0}   # 40s
    assert _overlap_ratio(w1, w2) == 1.0


def test_overlap_partial():
    """절반 겹침 → 0.5."""
    w1 = {"start_epoch": 100.0, "end_epoch": 110.0}   # 10s
    w2 = {"start_epoch": 105.0, "end_epoch": 115.0}   # 10s, 5s 겹침
    assert _overlap_ratio(w1, w2) == 0.5


def test_overlap_disjoint():
    w1 = {"start_epoch": 100.0, "end_epoch": 110.0}
    w2 = {"start_epoch": 200.0, "end_epoch": 210.0}
    assert _overlap_ratio(w1, w2) == 0.0


def test_overlap_invalid_window_returns_zero():
    assert _overlap_ratio({}, {"start_epoch": 1, "end_epoch": 2}) == 0.0
    assert _overlap_ratio(None, None) == 0.0  # type: ignore[arg-type]


# ── _cluster_signals ──────────────────────────────────────────────────────

def test_cluster_groups_overlapping_signals_for_same_sta():
    sigs = [
        {"sta_mac": "AA", "signal_type": "weak_rssi",
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
        {"sta_mac": "AA", "signal_type": "high_retry",
         "time_window": {"start_epoch": 102, "end_epoch": 108}},
    ]
    clusters = _cluster_signals(sigs)
    assert len(clusters) == 1
    assert len(clusters[0]) == 2


def test_cluster_separates_different_stas():
    sigs = [
        {"sta_mac": "AA", "signal_type": "weak_rssi",
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
        {"sta_mac": "BB", "signal_type": "weak_rssi",
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
    ]
    clusters = _cluster_signals(sigs)
    assert len(clusters) == 2


def test_cluster_separates_disjoint_windows():
    sigs = [
        {"sta_mac": "AA", "signal_type": "weak_rssi",
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
        {"sta_mac": "AA", "signal_type": "high_retry",
         "time_window": {"start_epoch": 200, "end_epoch": 210}},
    ]
    clusters = _cluster_signals(sigs)
    assert len(clusters) == 2


# ── _confidence ───────────────────────────────────────────────────────────

def test_confidence_increases_with_distinct_signal_count():
    base_window = {"start_epoch": 100, "end_epoch": 110}
    c2 = _confidence([
        {"signal_type": SIG_WEAK_RSSI, "time_window": base_window},
        {"signal_type": SIG_HIGH_RETRY, "time_window": base_window},
    ])
    c3 = _confidence([
        {"signal_type": SIG_WEAK_RSSI, "time_window": base_window},
        {"signal_type": SIG_HIGH_RETRY, "time_window": base_window},
        {"signal_type": SIG_SLOW_ROAMING, "time_window": base_window},
    ])
    assert c2 < c3
    assert c2 <= 0.95
    assert c3 <= 0.95


def test_confidence_duplicate_types_do_not_inflate():
    """같은 타입 중복은 confidence를 키우지 않음."""
    base_window = {"start_epoch": 100, "end_epoch": 110}
    c_single_dup = _confidence([
        {"signal_type": SIG_WEAK_RSSI, "time_window": base_window},
        {"signal_type": SIG_WEAK_RSSI, "time_window": base_window},
    ])
    c_two_distinct = _confidence([
        {"signal_type": SIG_WEAK_RSSI, "time_window": base_window},
        {"signal_type": SIG_HIGH_RETRY, "time_window": base_window},
    ])
    assert c_single_dup < c_two_distinct


# ── build_correlations ────────────────────────────────────────────────────

def test_no_correlations_when_single_signal_only():
    diag = _diag([
        ("STA1", "AA:BB:CC:DD:EE:01",
         [_make_issue(SIG_WEAK_RSSI, 100, 110, [1, 2])]),
    ])
    assert build_correlations(diag) == []


def test_correlation_built_when_signals_overlap():
    diag = _diag([
        ("STA1", "AA:BB:CC:DD:EE:01", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1, 2]),
            _make_issue(SIG_HIGH_RETRY, 102, 108, [3, 4]),
        ]),
    ])
    corrs = build_correlations(diag)
    assert len(corrs) == 1
    c = corrs[0]
    assert c["sta_mac"] == "AA:BB:CC:DD:EE:01"
    assert c["confidence"] >= 0.5
    assert set(c["frame_refs"]) == {1, 2, 3, 4}
    assert {s["type"] for s in c["signals"]} == {SIG_WEAK_RSSI, SIG_HIGH_RETRY}


def test_correlation_title_matches_known_combo():
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 102, 108, [2]),
            _make_issue(SIG_SLOW_ROAMING, 103, 109, [3]),
        ]),
    ])
    corrs = build_correlations(diag)
    assert len(corrs) == 1
    assert corrs[0]["title"] == "약전계로 인한 multi-symptom (느린 로밍 동반)"


def test_correlation_title_distinguishes_slow_vs_frequent_roaming():
    """동일 multi-symptom 조합이라도 슬로우/잦은 로밍 변종은 제목에서 구분된다."""
    from analyzer.core.modules.causality import SIG_FREQUENT_ROAMING
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 102, 108, [2]),
            _make_issue(SIG_FREQUENT_ROAMING, 103, 109, [3]),
        ]),
    ])
    corrs = build_correlations(diag)
    assert len(corrs) == 1
    assert corrs[0]["title"] == "약전계로 인한 multi-symptom (잦은 로밍 동반)"


def test_correlation_title_generic_when_no_rule_matches():
    diag = _diag([
        ("STA1", "AA", [
            # 두 signal이 어떤 TITLE_RULES에도 매칭 안 되는 조합.
            _make_issue("anomaly", 100, 110, [1]),
            _make_issue(SIG_HIGH_LOSS, 102, 108, [2]),
        ]),
    ])
    corrs = build_correlations(diag)
    # HIGH_LOSS는 sta_diags에 들어가지 않는 네트워크 signal이지만 fixture상
    # 강제로 sta_diags 안에 넣으면 클러스터링 됨. 룰 미일치 → generic 제목.
    assert len(corrs) == 1
    assert corrs[0]["title"] == "다중 신호 동시 관찰"


def test_correlations_sorted_by_confidence_desc():
    """STA가 둘이고 한쪽은 2 signal, 다른쪽은 3 signal — 3 signal이 먼저."""
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 100, 110, [2]),
        ]),
        ("STA2", "BB", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [3]),
            _make_issue(SIG_HIGH_RETRY, 100, 110, [4]),
            _make_issue(SIG_SLOW_ROAMING, 100, 110, [5]),
        ]),
    ])
    corrs = build_correlations(diag)
    assert len(corrs) == 2
    assert corrs[0]["sta_mac"] == "BB"
    assert corrs[0]["confidence"] >= corrs[1]["confidence"]


def test_signals_carry_issue_refs():
    """correlation의 signals 항목은 원본 issue 위치를 가리켜야 한다."""
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 102, 108, [2]),
        ]),
    ])
    corrs = build_correlations(diag)
    refs_by_type = {s["type"]: s["issue_refs"] for s in corrs[0]["signals"]}
    # scope=sta 신호는 sta_diag_index + issue_index를 가리킨다.
    assert refs_by_type[SIG_WEAK_RSSI] == [
        {"scope": "sta", "sta_diag_index": 0, "issue_index": 0}
    ]
    assert refs_by_type[SIG_HIGH_RETRY] == [
        {"scope": "sta", "sta_diag_index": 0, "issue_index": 1}
    ]


def test_correlation_time_window_is_union():
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 105, 120, [2]),
        ]),
    ])
    corrs = build_correlations(diag)
    tw = corrs[0]["time_window"]
    assert tw["start_epoch"] == 100
    assert tw["end_epoch"] == 120


# ── _overlap_ratio edge cases (review fixes) ──────────────────────────────

def test_overlap_invalid_window_end_before_start():
    """end < start인 잘못된 윈도우는 0.0 반환(방어)."""
    bad = {"start_epoch": 110.0, "end_epoch": 100.0}
    good = {"start_epoch": 100.0, "end_epoch": 110.0}
    assert _overlap_ratio(bad, good) == 0.0
    assert _overlap_ratio(good, bad) == 0.0


def test_overlap_point_inside_interval():
    """점 윈도우가 더 큰 윈도우 안에 있으면 1.0 — sparse evidence 매칭."""
    point = {"start_epoch": 105.0, "end_epoch": 105.0}
    interval = {"start_epoch": 100.0, "end_epoch": 110.0}
    assert _overlap_ratio(point, interval) == 1.0
    assert _overlap_ratio(interval, point) == 1.0


def test_overlap_point_outside_interval():
    point = {"start_epoch": 200.0, "end_epoch": 200.0}
    interval = {"start_epoch": 100.0, "end_epoch": 110.0}
    assert _overlap_ratio(point, interval) == 0.0


def test_overlap_two_same_point():
    p = {"start_epoch": 100.0, "end_epoch": 100.0}
    assert _overlap_ratio(p, p) == 1.0


# ── _window_union edge cases ──────────────────────────────────────────────

def test_window_union_empty_returns_none():
    assert _window_union([]) is None


def test_window_union_all_none_returns_none():
    assert _window_union([None, None]) is None  # type: ignore[list-item]


def test_window_union_mixed_includes_valid():
    out = _window_union([
        None,                                        # type: ignore[list-item]
        {"start_epoch": 100, "end_epoch": 110},
        {"start_epoch": 105, "end_epoch": 120},
    ])
    assert out == {"start_epoch": 100, "end_epoch": 120}


# ── _explanation_for ──────────────────────────────────────────────────────

def test_explanation_uses_msg_only_no_english_keys():
    """[high_retry] 같은 영어 키를 prepend하지 않고 msg만 연결."""
    out = _explanation_for([
        {"signal_type": SIG_WEAK_RSSI, "msg": "RSSI 평균 -70dBm"},
        {"signal_type": SIG_HIGH_RETRY, "msg": "Retry율 30%"},
    ])
    assert out == "RSSI 평균 -70dBm · Retry율 30%"
    assert "[" not in out and "weak_rssi" not in out


def test_explanation_filters_empty_msg():
    out = _explanation_for([
        {"signal_type": SIG_WEAK_RSSI, "msg": "RSSI 약함"},
        {"signal_type": SIG_HIGH_RETRY},  # msg 누락
    ])
    assert out == "RSSI 약함"


# ── _cluster_signals defensive ────────────────────────────────────────────

def test_cluster_handles_missing_sta_mac():
    """sta_mac 키가 누락된 signal도 KeyError 없이 처리."""
    sigs = [
        {"signal_type": SIG_WEAK_RSSI,  # sta_mac 누락
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
        {"signal_type": SIG_HIGH_RETRY,  # sta_mac 누락
         "time_window": {"start_epoch": 100, "end_epoch": 110}},
    ]
    clusters = _cluster_signals(sigs)
    assert len(clusters) == 1


# ── build_correlations defensive ──────────────────────────────────────────

def test_build_correlations_none_input_returns_empty():
    assert build_correlations(None) == []  # type: ignore[arg-type]


def test_build_correlations_non_dict_input_returns_empty():
    assert build_correlations([]) == []  # type: ignore[arg-type]
    assert build_correlations("oops") == []  # type: ignore[arg-type]


# ── _collect_signals + _attach_network_signals (option A 확장) ────────────

def test_collect_signals_separates_sta_and_network():
    """sta_diags issue는 sta 신호로, all_issues 중 STA 카테고리 아닌 것은 network."""
    diag = {
        "sta_diags": [{
            "name": "STA1", "mac": "AA",
            "issues": [
                {"signal_type": SIG_WEAK_RSSI, "msg": "RSSI",
                 "time_window": {"start_epoch": 100, "end_epoch": 110},
                 "frame_refs": [1]},
            ],
        }],
        "issues": [
            # 네트워크 카테고리 — sta name과 다름
            {"category": "Ping", "signal_type": SIG_HIGH_LOSS, "msg": "Loss",
             "time_window": {"start_epoch": 100, "end_epoch": 110},
             "frame_refs": [9]},
            # sta_diags에서 승격된 항목 — 같은 sta name → 중복으로 제외돼야
            {"category": "STA1", "signal_type": SIG_WEAK_RSSI, "msg": "RSSI",
             "time_window": {"start_epoch": 100, "end_epoch": 110},
             "frame_refs": [1]},
        ],
    }
    sta_sigs, net_sigs = _collect_signals(diag)
    assert len(sta_sigs) == 1
    assert sta_sigs[0]["signal_type"] == SIG_WEAK_RSSI
    assert len(net_sigs) == 1
    assert net_sigs[0]["signal_type"] == SIG_HIGH_LOSS
    assert net_sigs[0]["issue_scope"] == "net"


def test_attach_network_signals_joins_overlapping_clusters():
    """network signal이 시간 겹치는 STA cluster에 cross-attach."""
    cluster = [
        {"sta_mac": "AA", "signal_type": SIG_WEAK_RSSI,
         "time_window": {"start_epoch": 100, "end_epoch": 110},
         "frame_refs": [1], "msg": "weak"},
        {"sta_mac": "AA", "signal_type": SIG_HIGH_RETRY,
         "time_window": {"start_epoch": 100, "end_epoch": 110},
         "frame_refs": [2], "msg": "retry"},
    ]
    clusters = [cluster]
    net_signals = [{
        "sta_mac": None, "signal_type": SIG_HIGH_LOSS,
        "time_window": {"start_epoch": 102, "end_epoch": 108},
        "frame_refs": [9], "msg": "loss", "issue_scope": "net",
    }]
    _attach_network_signals(clusters, net_signals)
    assert len(clusters[0]) == 3
    assert any(s["signal_type"] == SIG_HIGH_LOSS for s in clusters[0])


def test_build_correlations_uses_network_signals_to_complete_combo():
    """STA 단일 신호 + 시간 겹치는 network signal → 종합 결론으로 묶임.

    'high_retry + high_loss' 룰이 매칭되어 generic 제목 대신 명시 제목.
    """
    diag = {
        "sta_diags": [{
            "name": "STA1", "mac": "AA",
            "issues": [{
                "signal_type": SIG_HIGH_RETRY, "msg": "Retry율 30%",
                "time_window": {"start_epoch": 100, "end_epoch": 110},
                "frame_refs": [1], "severity": "high",
            }],
        }],
        "issues": [{
            "category": "Ping", "signal_type": SIG_HIGH_LOSS,
            "msg": "Ping Loss 10%",
            "time_window": {"start_epoch": 102, "end_epoch": 108},
            "frame_refs": [9], "severity": "high",
        }],
    }
    corrs = build_correlations(diag)
    assert len(corrs) == 1
    c = corrs[0]
    types = {s["type"] for s in c["signals"]}
    assert SIG_HIGH_RETRY in types and SIG_HIGH_LOSS in types
    assert c["title"] == "혼잡으로 인한 ping loss"
    # network signal의 issue_ref는 scope="net"
    net_refs = next(s["issue_refs"] for s in c["signals"] if s["type"] == SIG_HIGH_LOSS)
    assert net_refs == [{"scope": "net", "issue_index": 0}]


def test_build_correlations_no_correlation_without_sta_signal():
    """sta_diags signal이 0이면 network signal만 있어도 cluster 생성 X."""
    diag = {
        "sta_diags": [],
        "issues": [{
            "category": "Ping", "signal_type": SIG_HIGH_LOSS,
            "time_window": {"start_epoch": 100, "end_epoch": 110},
            "frame_refs": [9], "msg": "loss",
        }],
    }
    assert build_correlations(diag) == []


def test_build_correlations_isolated_from_unknown_input():
    """build_correlations는 예측 가능한 형태로만 동작 — sta_diags 없으면 빈."""
    assert build_correlations({"sta_diags": None, "issues": None}) == []  # type: ignore[dict-item]


def test_correlation_signals_have_no_weight_field():
    """weight = 1/N 균등은 정보량 0이라 필드 자체를 노출하지 않는다."""
    diag = _diag([
        ("STA1", "AA", [
            _make_issue(SIG_WEAK_RSSI, 100, 110, [1]),
            _make_issue(SIG_HIGH_RETRY, 102, 108, [2]),
        ]),
    ])
    corrs = build_correlations(diag)
    for sig in corrs[0]["signals"]:
        assert "weight" not in sig, (
            "weight 필드는 균등 분배라 의미 없어 제거 — consumer 잘못된 기대 방지"
        )


def test_attach_network_signals_uses_any_member_overlap_not_union():
    """cluster union이 아닌 any-member 정책 — cluster 가운데 빈 시간대의
    network 사건이 STA 신호와 시간 안 맞으면 attach 되면 안 된다."""
    cluster = [
        {"sta_mac": "AA", "signal_type": SIG_WEAK_RSSI,
         "time_window": {"start_epoch": 100, "end_epoch": 110},
         "frame_refs": [1], "msg": "weak"},
        {"sta_mac": "AA", "signal_type": SIG_HIGH_RETRY,
         "time_window": {"start_epoch": 200, "end_epoch": 210},
         "frame_refs": [2], "msg": "retry"},
    ]
    clusters = [cluster]
    # network 사건: t=150~160 — union(100~210) 안이지만 멤버 어느 쪽과도 겹침 0.
    net_signals = [{
        "sta_mac": None, "signal_type": SIG_HIGH_LOSS,
        "time_window": {"start_epoch": 150, "end_epoch": 160},
        "frame_refs": [9], "msg": "loss", "issue_scope": "net",
    }]
    _attach_network_signals(clusters, net_signals)
    types = {s["signal_type"] for s in clusters[0]}
    assert SIG_HIGH_LOSS not in types, (
        "union 정책이라면 잘못 attach되겠지만 any-member 정책에선 거부돼야 함"
    )


def test_attach_network_signals_any_member_overlap_with_one_member():
    """cluster 멤버 중 하나라도 시간 겹치면 attach (any-member 정책)."""
    cluster = [
        {"sta_mac": "AA", "signal_type": SIG_WEAK_RSSI,
         "time_window": {"start_epoch": 100, "end_epoch": 110},
         "frame_refs": [1], "msg": "weak"},
        {"sta_mac": "AA", "signal_type": SIG_HIGH_RETRY,
         "time_window": {"start_epoch": 200, "end_epoch": 210},
         "frame_refs": [2], "msg": "retry"},
    ]
    clusters = [cluster]
    # 멤버 B(200~210)와 정확히 겹침.
    net_signals = [{
        "sta_mac": None, "signal_type": SIG_HIGH_LOSS,
        "time_window": {"start_epoch": 205, "end_epoch": 208},
        "frame_refs": [9], "msg": "loss", "issue_scope": "net",
    }]
    _attach_network_signals(clusters, net_signals)
    types = {s["signal_type"] for s in clusters[0]}
    assert SIG_HIGH_LOSS in types


# ── 시간이 실제로 맞을 때만 묶는다 ─────────────────────────────────────────

def _net(stype, start, end, **extra):
    return {**_make_issue(stype, start, end, [9]), "category": "네트워크", **extra}


def test_signals_that_span_the_capture_are_not_tied():
    """캡처 내내 이어진 신호는 모든 것과 겹친다 — 겹쳤다는 사실이 아무것도 말해 주지 않는다."""
    whole = [_make_issue(t, 0, 7200, [1]) for t in ("mcs_hotspot", "frequent_roaming", "signal_cliff")]
    diag = _diag([("STA1", "AA", [*whole, _make_issue(SIG_HIGH_RETRY, 102, 108, [2])])])
    diag["issues"] = [_net("legacy_heavy", 0, 7200), _net("delay_zone", 5, 7100)]
    assert build_correlations(diag) == []


def test_signals_within_a_minute_are_tied_and_longer_ones_are_not():
    for length, tied in ((60, 1), (61, 0)):
        diag = _diag([("STA1", "AA", [_make_issue(SIG_WEAK_RSSI, 100, 100 + length, [1]),
                                      _make_issue(SIG_HIGH_RETRY, 102, 108, [2])])])
        assert len(build_correlations(diag)) == tied


def test_short_capture_is_not_tied_by_signals_that_span_it():
    """24초짜리 캡처에서는 캡처 전체에 걸친 신호도 1분보다 짧다."""
    diag = _diag([("STA1", "AA", [_make_issue(SIG_HIGH_RETRY, 100, 109, [1])])])
    diag["issues"] = [_net("anomaly", 100, 124)]
    assert build_correlations(diag, capture_sec=24) == []
    # 절반 이하만 차지하는 신호끼리는 짧은 캡처에서도 묶는다.
    diag["issues"] = [_net("anomaly", 100, 112)]
    assert len(build_correlations(diag, capture_sec=24)) == 1


def test_network_totals_are_not_blamed_on_one_station():
    """네트워크 전체의 재시도율, 느린 로밍, 예전 방식 송신 비율에는 다른 장치의 몫이 섞여 있다."""
    for total in (SIG_SLOW_ROAMING, SIG_HIGH_RETRY, "legacy_heavy"):
        diag = _diag([("STA1", "AA", [_make_issue(SIG_WEAK_RSSI, 100, 110, [1])])])
        diag["issues"] = [_net(total, 100, 110)]
        assert build_correlations(diag) == []


def test_loss_of_another_station_is_not_attached():
    diag = _diag([("STA1", "AA", [_make_issue(SIG_HIGH_RETRY, 100, 110, [1])]),
                  ("STA2", "BB", [_make_issue(SIG_HIGH_RETRY, 100, 110, [2])])])
    diag["issues"] = [_net("wired_loss", 101, 106, sta_macs=["BB"])]
    assert [c["sta_mac"] for c in build_correlations(diag)] == ["BB"]
    # 어느 장치의 손실인지 모르면 전처럼 시간이 맞는 장치에 모두 붙인다.
    diag["issues"] = [_net("wired_loss", 101, 106)]
    assert {c["sta_mac"] for c in build_correlations(diag)} == {"AA", "BB"}


def test_diagnosis_passes_the_capture_length(monkeypatch):
    from analyzer.core.modules import causality
    from analyzer.web.structured import _structured_diagnosis
    from tests.conftest import make_frame

    seen = []
    monkeypatch.setattr(causality, "build_correlations", lambda d, capture_sec=None: seen.append(capture_sec) or [])
    _structured_diagnosis({}, [make_frame(number=i, epoch=1000.0 + i * 8) for i in range(4)])
    _structured_diagnosis({}, [])
    assert seen == [24.0, None]


def _diagnose(frames, retry_pct, ping=None, roles=None):
    """프레임에서 신호·급강하를 만들어 진단까지 돌린다. retry_pct는 STA1, STA2, … 차례."""
    from analyzer.web.signal_cliff import analyze_signal_cliffs
    from analyzer.web.structured import _structured_diagnosis, _structured_signal
    from tests.conftest import SAMPLE_ROLES, FrameIndex

    roles = roles or SAMPLE_ROLES
    index = FrameIndex(frames, dict(roles))
    signal = _structured_signal(frames, roles, index)
    return _structured_diagnosis({
        "ping": ping or {}, "signal": signal, "signal_cliffs": analyze_signal_cliffs(signal),
        "device_stats": {n: {"retry_pct": p, "retry_base": 100} for n, p in zip(signal["stas"], retry_pct)},
    }, frames, index)


def test_drop_and_retry_burst_at_the_same_instant_are_tied():
    from tests.conftest import make_frame

    frames = [make_frame(number=i, epoch=1000 + i / 10, subtype="40", rssi="-50" if i < 945 else "-75",
                         retry=945 <= i < 985) for i in range(1, 2000)]
    diag = _diagnose(frames, (30, 0))
    drop = next(i for i in diag["sta_diags"][0]["issues"] if i["signal_type"] == "signal_cliff")
    assert drop["time_window"]["start_epoch"] <= 1094.5 <= drop["time_window"]["end_epoch"]
    assert {frames[n - 1].rssi for n in drop["frame_refs"]} == {"-50", "-75"}
    assert [c["title"] for c in diag["correlations"]] == ["신호 급강하로 인한 retry 폭증"]


def test_ping_loss_is_tied_only_to_the_station_that_lost_it():
    """손실률은 네트워크 전체의 값이지만, 근거 프레임은 어느 장치의 손실인지 안다."""
    from tests.conftest import STA1, STA2, make_frame

    frames = []
    for i in range(200):
        for k, sta in enumerate((STA1, STA2)):
            frames.append(make_frame(number=2 * i + k + 1, epoch=1000.0 + i + k / 10, ta=sta, subtype="40", rssi="-50",
                                     retry=60 <= i < 65, ip_src=f"10.0.0.{k + 1}", ip_dst="10.0.0.9", icmp_type="8"))
    lost = [{"req_num": 2 * i + 2, "epoch": 1000.0 + i, "status": "loss", "src": "10.0.0.2", "dst": "10.0.0.9", "ident": ""}
            for i in (60, 61, 62)]
    diag = _diagnose(frames, (30, 30), {"available": True, "stats": {"loss_pct": 10, "total": 200},
                                        "losses": lost, "full_list": lost})
    assert [(c["sta_mac"], c["title"]) for c in diag["correlations"]] == [(STA2, "혼잡으로 인한 ping loss")]


def test_ping_loss_between_stations_is_tied_to_both():
    """AP를 거치는 ping — 손실된 요청 프레임에는 보낸 장치만 있지만 받는 장치의 재시도도 원인일 수 있다."""
    from analyzer.web.structured import _structured_ping
    from tests.conftest import AP1, SAMPLE_ROLES, STA1, STA2, make_frame

    STA3 = "aa:bb:cc:00:00:04"
    roles = {**SAMPLE_ROLES, STA3: {"role": "STA", "name": "STA3"}}
    frames = []

    def add(epoch, ta, ra, **kw):
        frames.append(make_frame(number=len(frames) + 1, epoch=1000.0 + epoch, ta=ta, ra=ra, subtype="40", rssi="-50", **kw))

    for i in range(100):
        burst = 40 <= i < 50
        request = {"ip_src": "10.0.0.1", "ip_dst": "10.0.0.2", "icmp_type": "8", "icmp_ident": "7", "icmp_seq": str(i)}
        reply = {**request, "ip_src": "10.0.0.2", "ip_dst": "10.0.0.1", "icmp_type": "0"}
        add(i, STA1, AP1, **request)
        if not burst:
            add(i + 0.01, AP1, STA2, **request)
            add(i + 0.02, STA2, AP1, **reply)
            add(i + 0.03, AP1, STA1, **reply)
        for k in range(6):
            add(i + 0.1 + k / 100, STA2, AP1, retry=burst)
            add(i + 0.2 + k / 100, STA3, AP1, retry=burst)
    diag = _diagnose(frames, (0, 30, 30), _structured_ping(frames, roles), roles)

    [loss] = [i for i in diag["issues"] if i.get("signal_type") == "high_loss"]
    assert loss["sta_macs"] == sorted([STA1, STA2])
    assert [(c["sta_mac"], c["title"]) for c in diag["correlations"]] == [(STA2, "혼잡으로 인한 ping loss")]
