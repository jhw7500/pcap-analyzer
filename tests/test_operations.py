"""여러 명이 함께 쓰는 서버 — 분석은 정한 수만 동시에 돌고, 저장하다 끊겨도 원래 파일이 남는다."""
import fnmatch
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import config
from analyzer.errors import ErrorCode
from app import app
from routes import upload

PCAP = b"\xd4\xc3\xb2\xa1" + b"\x00" * 64
client = TestClient(app)


def _until(check, timeout=5.0):
    end = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < end, "기다리던 상태가 오지 않았다"
        time.sleep(0.01)


class Runs:
    """올린 이름별로 분석을 붙잡아 두고, 시작한 순서를 적는다."""

    def __init__(self, monkeypatch, tmp_path, limit):
        self.started, self.paths, self.replies, self.threads, self.gates = [], {}, {}, {}, {}
        monkeypatch.setenv("PCAP_MAX_CONCURRENT_ANALYSES", str(limit))
        monkeypatch.setattr(config, "detect_tshark", lambda: "tshark")
        monkeypatch.setattr(config, "ensure_data_dir", lambda: tmp_path)
        monkeypatch.setattr(upload, "_QUEUE_POLL_SEC", 0.01)
        monkeypatch.setattr(upload, "run_analysis", self._run)
        upload._jobs.clear()

    def _run(self, path, ssid="", **_):
        self.started.append(ssid)
        self.paths[ssid] = path
        assert self.gates[ssid].wait(10)
        if ssid.startswith("fail"):
            raise RuntimeError("분석 실패")
        return {"id": ssid, "frame_count": 1, "structured": {}, "text_sections": []}

    def post(self, name):
        self.gates[name] = threading.Event()

        def send():
            quiet = TestClient(app, raise_server_exceptions=False)
            self.replies[name] = quiet.post("/api/upload", data={"ssid": name, "client_job_id": f"job-upload-{name}"},
                                            files={"file": ("a.pcap", PCAP)})

        self.threads[name] = threading.Thread(target=send, daemon=True)
        self.threads[name].start()
        _until(lambda: f"job-upload-{name}" in upload._jobs)

    def message(self, name):
        return client.get(f"/api/progress/job-upload-{name}").json()["msg"]

    def finish(self, name):
        self.gates[name].set()
        self.threads[name].join(10)
        return self.replies[name].status_code


@pytest.fixture
def runs(monkeypatch, tmp_path):
    made = []

    def make(limit):
        made.append(Runs(monkeypatch, tmp_path, limit))
        return made[-1]

    yield make
    for r in made:
        for gate in r.gates.values():
            gate.set()
        for thread in r.threads.values():
            thread.join(10)
    upload._jobs.clear()


def test_later_uploads_wait_for_their_turn(runs):
    r = runs(2)
    for name in ("one", "two", "three", "four"):
        r.post(name)
    _until(lambda: "앞에 3건" in r.message("four"))
    assert "앞에 2건" in r.message("three")
    assert sorted(r.started) == ["one", "two"]

    assert r.finish("two") == 200
    _until(lambda: "three" in r.started)
    _until(lambda: "앞에 2건" in r.message("four"))
    assert "four" not in r.started
    assert [r.finish(n) for n in ("one", "three", "four")] == [200, 200, 200]
    assert r.started[2:] == ["three", "four"]


def test_waiting_upload_can_be_cancelled(runs, monkeypatch):
    removed = []
    clean = upload._cleanup_tmps
    monkeypatch.setattr(upload, "_cleanup_tmps", lambda *p: (removed.extend(p), clean(*p)))
    r = runs(1)
    r.post("one")
    r.post("two")
    _until(lambda: "앞에 1건" in r.message("two"))
    waiting = upload._jobs["job-upload-two"]["tmp"]
    assert Path(waiting).exists()

    assert client.post("/api/cancel/job-upload-two").json()["status"] == "cancelled"
    r.threads["two"].join(10)
    assert r.replies["two"].json()["code"] == ErrorCode.CANCELLED.value
    assert waiting in removed and not Path(waiting).exists()
    assert r.started == ["one"] and r.finish("one") == 200


def test_failed_analysis_gives_up_its_turn(runs):
    r = runs(1)
    r.post("fail")
    r.post("next")
    _until(lambda: "앞에 1건" in r.message("next"))
    assert r.finish("fail") == 500
    _until(lambda: "next" in r.started)
    assert r.finish("next") == 200


def test_reused_job_id_goes_to_the_end_of_the_line(runs):
    """끝난 작업의 id를 다시 쓰면 먼저 온 작업보다 앞에 서면 안 된다."""
    r = runs(1)
    r.post("one")
    r.gates["one"].set()
    r.threads["one"].join(10)
    r.post("two")
    _until(lambda: "two" in r.started)
    r.post("one")
    _until(lambda: "앞에 1건" in r.message("one"))
    assert r.started == ["one", "two"]
    assert r.finish("two") == 200 and r.finish("one") == 200


@pytest.mark.parametrize("value, limit", [(None, 2), ("5", 5), (" 1 ", 1), (3, 3), ("0", 2), ("-1", 2), ("많이", 2), ("", 2)])
def test_analysis_limit_setting(tmp_path, monkeypatch, value, limit):
    monkeypatch.delenv("PCAP_MAX_CONCURRENT_ANALYSES", raising=False)
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "c.json")
    if value is not None:
        config.CONFIG_PATH.write_text(json.dumps({"max_concurrent_analyses": value}), encoding="utf-8")
    assert config.max_concurrent_analyses() == limit


class TestInterruptedSave:
    """디스크가 차거나 서버가 꺼져도 원래 파일이 반쪽이 되지 않는다."""

    @pytest.fixture
    def broken_disk(self, monkeypatch):
        """본문을 반만 쓰고 실패하는 디스크."""
        real = os.fsync

        def fail(fd):
            os.truncate(fd, 3)
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(os, "fsync", fail)
        yield
        monkeypatch.setattr(os, "fsync", real)

    def test_settings_file_survives(self, tmp_path, monkeypatch, broken_disk):
        path = tmp_path / "config.local.json"
        path.write_text('{"ai_model": "old"}', encoding="utf-8")
        monkeypatch.setattr(config, "CONFIG_PATH", path)
        with pytest.raises(OSError):
            config.set_values({"ai_model": "new"})
        assert json.loads(path.read_text(encoding="utf-8")) == {"ai_model": "old"}
        assert os.listdir(tmp_path) == ["config.local.json"]

    @pytest.mark.parametrize("busy, saved", [(3, "new"), (1000, "old")])
    def test_windows_may_hold_the_file_for_a_moment(self, tmp_path, monkeypatch, busy, saved):
        """Windows는 백신이나 다른 요청이 열어 둔 파일을 바꾸지 못하게 막는다."""
        path = tmp_path / "r.json"
        path.write_text("old", encoding="utf-8")
        real, tries = os.replace, []

        def replace(src, dst):
            tries.append(src)
            if len(tries) <= busy:
                raise PermissionError(13, "Access is denied")
            real(src, dst)
        monkeypatch.setattr(os, "replace", replace)
        monkeypatch.setattr(config, "_REPLACE_WAIT_SEC", 0)
        if saved == "new":
            config.write_text_atomic(path, "new")
        else:
            with pytest.raises(PermissionError):
                config.write_text_atomic(path, "new")
        assert path.read_text(encoding="utf-8") == saved
        assert os.listdir(tmp_path) == ["r.json"]

    def test_settings_page_says_the_save_failed(self, config_file, broken_disk):
        before = '{"ai_provider": "openai", "ai_model": "old"}'
        config_file.write_text(before, encoding="utf-8")
        server_pc = TestClient(app, base_url="http://localhost:8000", client=("127.0.0.1", 50000))
        resp = server_pc.post("/settings", data={"ai_provider": "claude", "ai_model": "new"})
        assert resp.status_code == 500 and "설정 파일에 쓸 수 없어" in resp.text
        assert "API 키를 새로 적었다면 다시 적어 주세요." in resp.text
        assert config_file.read_text(encoding="utf-8") == before

    def test_settings_are_saved_all_at_once(self, config_file, monkeypatch):
        """항목마다 저장하면 중간에 끊겼을 때 새 프로바이더와 예전 키가 섞인다."""
        saved, real = [], os.replace
        monkeypatch.setattr(os, "replace", lambda src, dst: (saved.append(dst), real(src, dst)))
        server_pc = TestClient(app, base_url="http://localhost:8000", client=("127.0.0.1", 50000))
        server_pc.post("/settings", data={"ai_provider": "claude", "ai_api_key": "k"}, follow_redirects=False)
        assert len(saved) == 1
        assert json.loads(config_file.read_text(encoding="utf-8"))["ai_api_key"] == "k"

    def test_result_survives_a_failed_review_save(self, tmp_path, monkeypatch, broken_disk):
        path = tmp_path / "r1.json"
        path.write_text('{"id": "r1", "structured": {}}', encoding="utf-8")
        monkeypatch.setattr(config, "ensure_data_dir", lambda: tmp_path)

        async def review(_):
            return {"review": "본문"}

        monkeypatch.setattr("routes.ai_review.run_review", review)
        quiet = TestClient(app, raise_server_exceptions=False)
        assert quiet.post("/api/ai/review/r1").status_code == 500
        assert json.loads(path.read_text(encoding="utf-8")) == {"id": "r1", "structured": {}}

    def test_half_written_result_is_not_listed(self, tmp_path, monkeypatch, runs, broken_disk):
        r = runs(1)
        r.post("one")
        assert r.finish("one") == 500
        assert list(tmp_path.iterdir()) == []

    def test_home_card_file_is_replaced_whole(self, tmp_path, monkeypatch, broken_disk):
        monkeypatch.setattr(config, "ensure_data_dir", lambda: tmp_path)
        upload.write_analysis_meta("r1", {"id": "r1"})
        assert list(tmp_path.iterdir()) == []


def test_saved_file_keeps_its_permissions_and_link(tmp_path):
    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    real.chmod(0o600)
    link = tmp_path / "config.local.json"
    link.symlink_to(real)
    old = os.umask(0o027)
    try:
        config.write_text_atomic(link, "한글")
        config.write_text_atomic(tmp_path / "new.json", "x")
    finally:
        os.umask(old)
    assert link.is_symlink() and real.read_text(encoding="utf-8") == "한글"
    assert real.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "new.json").stat().st_mode & 0o777 == 0o640


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root는 읽기 전용 파일에도 쓴다")
def test_read_only_file_is_not_replaced(tmp_path):
    """이름을 바꾸는 방식은 폴더 권한만 보므로, 일부러 잠근 파일도 바뀔 수 있다."""
    path = tmp_path / "config.local.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o444)
    with pytest.raises(PermissionError):
        config.write_text_atomic(path, "new")
    assert path.read_text(encoding="utf-8") == "{}" and os.listdir(tmp_path) == ["config.local.json"]


@pytest.mark.parametrize("listing", [".gitignore", "scripts/release-exclude.txt", "scripts/sync-from-linux.sh"])
def test_leftover_settings_file_never_leaves_the_server(listing, config_file, monkeypatch):
    """저장하다 서버가 죽으면 비밀번호와 API 키가 든 임시 파일이 남는다."""
    names = []
    monkeypatch.setattr(os, "replace", lambda src, dst: names.append(os.path.basename(src)))
    config.set_values({"ai_api_key": "k"})
    lines = (Path(config.__file__).parent / listing).read_text(encoding="utf-8").splitlines()
    patterns = [line.split("#")[0].strip().removeprefix("--exclude=") for line in lines]
    assert any(fnmatch.fnmatchcase(names[0], p) for p in patterns if "config.local.json" in p)


@pytest.mark.parametrize("name", ["key.pem", "server.key"])
@pytest.mark.parametrize("listing", [".gitignore", "scripts/release-exclude.txt", "scripts/sync-from-linux.sh"])
def test_https_key_never_leaves_the_server(listing, name):
    """안내대로 프로그램 폴더에 만든 키가 저장소, 배포본, Windows 복사본에 들어가면 회수할 수 없다."""
    lines = (Path(config.__file__).parent / listing).read_text(encoding="utf-8").splitlines()
    patterns = [line.split("#")[0].strip().removeprefix("--exclude=") for line in lines]
    assert any(fnmatch.fnmatchcase(name, p) for p in patterns)


def _page_data(html):
    return re.search(r'<script type="application/json" id="analysis-data">(.*?)</script>', html, re.S).group(1)


def test_page_hands_the_result_over_as_data(tmp_path, monkeypatch):
    """결과를 JS 코드로 심으면 브라우저가 큰 결과를 읽는 데 몇 배 오래 걸린다."""
    monkeypatch.setattr(config, "ensure_data_dir", lambda: tmp_path)
    structured = {"name": "</script>&<b>\u2028", "x": float("nan"), "y": [float("inf"), 1.5]}
    (tmp_path / "r1.json").write_text(json.dumps({"id": "r1", "pcap_name": "a.pcap", "pcap_size": 1, "frame_count": 1,
                                                  "analyzed_at": "now", "tshark_version": "t", "tshark_path": "t",
                                                  "structured": structured, "text_sections": []}), encoding="utf-8")
    html = client.get("/analysis/r1").text

    def refuse(token):
        raise AssertionError(f"JSON.parse가 거부하는 값: {token}")

    assert json.loads(_page_data(html), parse_constant=refuse) == {
        "name": "</script>&<b>\u2028", "x": None, "y": [None, 1.5]}
    assert "const DATA = JSON.parse(document.getElementById('analysis-data').textContent);" in html


@pytest.mark.skipif(not shutil.which("node"), reason="node가 있어야 화면 코드를 돌린다")
def test_retry_peak_time_matches_the_chart_below_it(tmp_path):
    """제목만 UTC로 적으면 바로 아래 그래프와 9시간 어긋난다."""
    peak = {"start": 1000.0, "duration": 10, "total": 60, "retry": 30, "retry_pct": 50, "sub_buckets": []}
    data = tmp_path / "data.json"
    data.write_text(json.dumps({"overview": {"devices": [{"name": "STA1", "count": 1}]}, "device_stats": {"STA1": {
        "role": "STA", "total_frames": 1, "retry_count": 0, "type_dist": {}, "subtype_dist": {}, "rssi_stats": {},
        "retry_peaks": [peak]}}}), encoding="utf-8")
    run = subprocess.run(["node", str(Path(__file__).with_name("screen_html.js")), str(data), "text"],
                         capture_output=True, text=True, timeout=30, env={**os.environ, "TZ": "Asia/Seoul"})
    assert run.returncode == 0, run.stderr[-800:]
    [title] = [x for x in json.loads(run.stdout) if x.startswith("Peak 1")]
    assert title.startswith("Peak 1: 09:16:40 ~ +10s")
