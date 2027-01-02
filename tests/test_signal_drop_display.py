"""순간 흔들림은 심각도 없는 참고 수치로 리포트·AI 입력·화면에 나온다."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ai.prompts import build_review_prompt
from analyzer.web.report import build_report_markdown

STA = {"name": "STA1", "mac": "02:00:00:00:00:02", "score": 90, "scores": {}, "metrics": {}, "issues": []}


def _structured(drops):
    return {"diagnosis": {"sta_diags": [STA]}, "signal_cliffs": {"STA1": drops}}


def _report(drops):
    return build_report_markdown({"id": "r1", "structured": _structured(drops), "text_sections": []})


def _cards(tmp_path, drops):
    if not shutil.which("node"):
        pytest.skip("node가 없다")
    data = tmp_path / "data.json"
    data.write_text(json.dumps(_structured(drops)), encoding="utf-8")
    run = subprocess.run(["node", str(Path(__file__).with_name("screen_html.js")), str(data)],
                         capture_output=True, text=True, check=True)
    return "".join(json.loads(run.stdout))


SWINGS = {"cliffs": [], "momentary": {"count": 1802, "max_db": 37}}
OLD = {"cliffs": [{"epoch": 1000, "drop_db": 12}, {"epoch": 1005, "drop_db": 22}]}


def test_report_lists_swings_as_reference():
    md = _report(SWINGS)
    assert "순간 흔들림(참고): 10dB 이상 1,802회, 최대 37dB" in md and "신호 급락" not in md


def test_prompt_says_swings_are_not_drops():
    prompt = build_review_prompt(_structured(SWINGS))
    assert "순간 흔들림(참고, 급강하 아님) STA1: 10dB 이상 1,802회, 최대 37dB" in prompt
    assert "신호 절벽" not in prompt


def test_drops_that_may_have_lasted_are_listed_apart(tmp_path):
    drops = {"cliffs": [], "momentary": {"count": 0, "max_db": 0}, "unclear": [{"epoch": 1000, "drop_db": 12}] * 3}
    why = "천천히 떨어졌거나 앞뒤로 신호가 드문드문 잡힘"
    assert f"이어졌을 수 있는 하락: 3회 ({why})" in _report(drops)
    assert f"이어졌을 수 있는 하락 STA1: 3회 (급강하로 단정할 수 없음 — {why})" in build_review_prompt(_structured(drops))
    assert "이어졌을 수 있는 하락 3회" in _cards(tmp_path, drops)
    for text in (_report(drops), build_review_prompt(_structured(drops)), _cards(tmp_path, drops)):
        assert "순간 흔들림" not in text


def test_device_card_shows_swings(tmp_path):
    assert "순간 흔들림 1,802회 (최대 37dB, 참고)" in _cards(tmp_path, SWINGS)


@pytest.mark.parametrize("drops", [OLD, {"cliffs": [], "momentary": {"count": 0, "max_db": 0}},
                                   {"cliffs": [], "momentary": None}, None])
def test_nothing_is_added_without_swings(tmp_path, drops):
    """예전 결과에는 참고 수치가 없다 — 화면과 리포트가 전과 같아야 한다."""
    for text in (_report(drops), build_review_prompt(_structured(drops)), _cards(tmp_path, drops)):
        assert "순간 흔들림" not in text and "이어졌을 수 있는" not in text


def test_old_result_still_lists_its_drops():
    assert "신호 급락: 2회 (최대 22dB)" in _report(OLD)
    assert "신호 절벽(RSSI 급강하) 2건" in build_review_prompt(_structured(OLD))
