"""밖에서 온 글은 명령이나 태그가 되지 않고, 비밀번호는 기록에 남지 않는다 (보안)."""
import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ai import provider
from analyzer.casefile_builder import build_casefile
from analyzer.casefile_serializer import render_casefile_html, validate_casefile
from analyzer.core import extractor, timesync


def t(name):
    """어느 칸에서 왔는지 알 수 있는 표식. 글자 자리와 속성 자리 모두에서 빠져나오려 한다."""
    return f'{name}"><i data-from={name}>'


PING = {"req_num": 1, "reply_num": 2, "rtt_ms": 1.0, "has_retry": False, "epoch": 1000.0,
        "seq": t("ping-seq"), "req_time": t("req-time"), "reply_time": t("reply-time"),
        "src": t("ping-src"), "dst": t("ping-dst"), "status": "matched"}
STATS = {"role": t("stat-role"), "total_frames": 1, "tx_frames": 1, "retry_count": 0, "retry_pct": 0,
         "type_dist": {}, "subtype_dist": {}, "rssi_stats": {}}
ISSUE = {"severity": "high", "category": t("category"), "msg": t("msg"), "action": t("action")}
SCREEN = {
    "overview": {"total_frames": 1, "duration_sec": 1, "retry_pct": 0, "per_second": [],
                 "devices": [{"name": t("dev-name"), "mac": t("dev-mac"), "role": t("dev-role"), "count": 1,
                              "ips": [t("dev-ip"), t("dev-ip2")]}],
                 "channels": {"by_channel": [{"channel": 1, "band": t("band"), "freq": 2412, "frames": 1}]}},
    "merge": {"duplicates": 1, "coverage": {"both": 1, "only": {t("only-tag"): 1}}},
    "sources": [{"tag": "w1", "name": t("sniffer-name")}],
    "sniffer_compare": {"tags": ["w1", "w2"], "coverage": {"groups_total": 2, "both": 1, "only": {"w1": 1}}},
    "roaming": {"sequences": [{"sta_name": t("roam-sta"), "ap_name": t("roam-ap"), "prev_ap_name": t("roam-prev"),
                               "assoc_type": t("assoc"), "auth_epoch": 1000.0, "assoc_epoch": 1000.1, "gap_ms": 1.0}]},
    "station_logs": {"stations": [{"name": t("log-name"), "sta_ip": t("log-ip"), "sta_name": t("log-sta"),
                                   "warnings": [t("log-warning")], "attached": 1, "roam_total": 1}]},
    "device_stats": {t("stat-name"): STATS},
    "ping": {"stats": {"count": 1, "loss_count": 0, "loss_pct": 0}, "full_list": [PING], "pairs": [PING], "losses": [],
             "observations": [{"direction": "request", "icmp_type": t("icmp-type"), "seq": t("obs-seq"),
                               "ident": t("obs-ident"), "frame_num": 1, "time": t("obs-time"),
                               "src": t("obs-src"), "dst": t("obs-dst")}],
             "loss_streaks": [{"device": t("streak-device"), "count": 2, "frame_refs": [1]}]},
    "diagnosis": {"health": {"score": 50, "grade": t("grade"), "color": "red"}, "issues": [ISSUE], "summary": {},
                  "sta_diags": [{"name": t("card-name"), "score": 50, "scores": {}, "metrics": {},
                                 "issues": [{**ISSUE, "msg": t("card-msg")}]}],
                  "correlations": [{"title": t("corr-title"), "explanation": t("corr-text"), "sta_name": t("corr-sta"),
                                    "confidence": 0.5, "signals": [{"type": t("corr-signal")}]}]},
}


def _names(node):
    if isinstance(node, dict):
        return {n for k, v in node.items() for n in _names(k) | _names(v)}
    if isinstance(node, list):
        return {n for v in node for n in _names(v)}
    return set(re.findall(r"data-from=([\w-]+)", node)) if isinstance(node, str) else set()


@pytest.mark.skipif(not shutil.which("node"), reason="node가 있어야 화면 코드를 돌린다")
def test_screen_shows_text_as_text(tmp_path):
    data = tmp_path / "data.json"
    data.write_text(json.dumps(SCREEN), encoding="utf-8")
    run = subprocess.run(["node", str(Path(__file__).with_name("screen_html.js")), str(data)],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr[-800:]
    shown = "\n".join(json.loads(run.stdout))
    assert set(re.findall(r"<i data-from=([\w-]+)", shown)) == set()
    assert set(re.findall(r"&quot;&gt;&lt;i data-from=([\w-]+)", shown)) == _names(SCREEN)


def test_casefile_shows_text_as_text():
    lost = {**PING, "status": "loss", "rtt_ms": None, "reply_num": None}
    casefile = build_casefile({"id": t("id"), "pcap_name": "a.pcap", "text_sections": [],
                               "structured": {"overview": {"total_frames": 1, "retry_pct": 0},
                                              "ping": {"full_list": [lost], "stats": {}}}})
    page = render_casefile_html(validate_casefile(casefile))
    assert "&lt;i data-from=id" in page and "<i data-from=" not in page
    assert "<br>" in page


@pytest.mark.skipif(not shutil.which("node"), reason="node가 있어야 화면 코드를 돌린다")
def test_ai_review_is_shown_as_written():
    """리뷰 본문은 캡처의 문자열을 옮겨 적을 수 있는 AI의 글이다."""
    page = Path("templates/analysis.html").read_text(encoding="utf-8")
    source = re.search(r"^function showAiReview\(.*?^}\n", page, re.S | re.M).group(0)
    run = subprocess.run(["node", "-e", """
        let _aiReviewCache; const made = {};
        const element = () => ({classList: {add() {}, remove() {}}});
        global.document = {createElement: element, body: {appendChild: e => { made['ai-review-panel'] = e; }},
            getElementById: id => id === 'ai-review-panel' ? made[id] : (made[id] = made[id] || element())};
        """ + source + """
        showAiReview(process.argv[1], 'x');
        const body = Object.values(made).map(e => e.textContent).filter(Boolean);
        console.log(JSON.stringify([made['ai-review-panel'].innerHTML, body]));
        """, t("review")], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr[-800:]
    html, body = json.loads(run.stdout)
    assert "data-from=" not in html and body == [t("review")]


def test_claude_cli_runs_without_tools(monkeypatch):
    """프롬프트에 캡처의 문자열이 들어가므로, 그 안의 지시가 서버에서 도구를 쓰게 두지 않는다."""
    called = []

    class Done:
        returncode = 0

        async def communicate(self, input):
            return b"ok", b""

    async def start(*args, **_):
        called.extend(args)
        return Done()
    monkeypatch.setattr(provider.shutil, "which", lambda _: "/usr/bin/claude")
    monkeypatch.setattr(provider.asyncio, "create_subprocess_exec", start)
    assert asyncio.run(provider.call_ai("claude_cli", "", "", "질문")) == "ok"
    assert called[called.index("--tools") + 1] == ""
    assert "--strict-mcp-config" in called and "--allowedTools" not in called


@pytest.fixture
def echoing_tshark(tmp_path, monkeypatch):
    """받은 인자를 오류 문구에 그대로 적고 실패한다."""
    monkeypatch.setattr(extractor, "_filter_unsupported_fields", lambda path: (extractor.TSHARK_FIELDS, [], []))
    path = tmp_path / "tshark"
    path.write_text('#!/bin/sh\necho "bad arguments: $*" >&2\nexit 1\n')
    path.chmod(0o755)
    return str(path)


def test_wifi_password_is_not_logged(echoing_tshark, capfd):
    warnings = []
    extractor.extract_frames("in.pcap", wpa_passphrase="s3cret-key", ssid="net", tshark_path=echoing_tshark,
                             warnings_out=warnings)
    log = capfd.readouterr().err + "".join(warnings)
    assert "호출 명령" in log and "bad arguments" in log and "s3cret" not in log


def test_clock_check_error_does_not_repeat_the_wifi_password(echoing_tshark):
    with pytest.raises(RuntimeError) as caught:
        timesync.extract_ntp_responses("in.pcap", ssid="net", passphrase="s3cret-key", tshark_path=echoing_tshark)
    assert "bad arguments" in str(caught.value) and "s3cret" not in str(caught.value)
