"""라우트 추가 테스트 — 분석 결과가 있는 시나리오."""

import json
import threading
from fastapi.testclient import TestClient

from app import app
from analyzer.core.modules.roaming import STA_SLOW_POLICY
from tests.conftest import remove_analysis_files
import config
from routes.upload import _sanitize_job_id, _jobs, _jobs_lock

client = TestClient(app)


def _create_fake_analysis(with_timeout: bool = True):
    """임시 분석 결과 JSON을 생성하고 ID를 반환."""
    data_dir = config.ensure_data_dir()
    fake_id = "test_fake_12345"
    result = {
        "id": fake_id,
        "pcap_name": "test.pcap",
        "pcap_size": 1024,
        "frame_count": 100,
        "analyzed_at": "2026-01-01 00:00:00",
        "structured": {
            "overview": {"total_frames": 100, "retry_pct": 5, "devices": []},
            "signal": {"stas": {}},
            "ping": {
                "full_list": [
                    {
                        "seq": "1",
                        "status": "matched",
                        "epoch": 1000.0,
                        "rtt_ms": 5.0,
                        "req_num": 10,
                        "req_time": "00:00:01.000",
                        "reply_num": 11,
                        "reply_time": "00:00:01.005",
                        "src": "10.0.0.1",
                        "dst": "10.0.0.2",
                        "src_mac": "STA1(0002)",
                        "dst_mac": "AP1(0001)",
                        "has_retry": False,
                        "req_rssi": -55,
                    },
                    {
                        "seq": "2",
                        "status": "loss",
                        "epoch": 1001.0,
                        "rtt_ms": None,
                        "req_num": 12,
                        "req_time": "00:00:02.000",
                        "reply_num": None,
                        "reply_time": None,
                        "src": "10.0.0.1",
                        "dst": "10.0.0.2",
                        "src_mac": "STA1(0002)",
                        "dst_mac": "AP1(0001)",
                        "has_retry": False,
                        "req_rssi": -60,
                    },
                ]
                if with_timeout
                else [],
                "pairs": [
                    {
                        "seq": "1",
                        "status": "matched",
                        "epoch": 1000.0,
                        "rtt_ms": 5.0,
                        "req_num": 10,
                        "req_time": "00:00:01.000",
                        "reply_num": 11,
                        "reply_time": "00:00:01.005",
                        "src": "10.0.0.1",
                        "dst": "10.0.0.2",
                        "src_mac": "STA1(0002)",
                        "dst_mac": "AP1(0001)",
                        "has_retry": False,
                        "req_rssi": -55,
                    }
                ]
                if with_timeout
                else [],
                "losses": [
                    {
                        "seq": "2",
                        "status": "loss",
                        "epoch": 1001.0,
                        "rtt_ms": None,
                        "req_num": 12,
                        "req_time": "00:00:02.000",
                        "reply_num": None,
                        "reply_time": None,
                        "src": "10.0.0.1",
                        "dst": "10.0.0.2",
                        "src_mac": "STA1(0002)",
                        "dst_mac": "AP1(0001)",
                        "has_retry": False,
                        "req_rssi": -60,
                    }
                ]
                if with_timeout
                else [],
                "stats": {
                    "count": 1,
                    "min": 5.0,
                    "max": 5.0,
                    "avg": 5.0,
                    "p50": 5.0,
                    "p95": 5.0,
                    "p99": 5.0,
                    "loss_count": 1,
                    "loss_pct": 50.0,
                }
                if with_timeout
                else {},
            },
            "roaming": {"sequences": []},
            "per_second": {"timeline": []},
            "device_stats": {},
            "delay_zones": {"delay_zones": []},
            "anomaly_frames": {"anomalies": []},
            "diagnosis": {
                "health": {"score": 80, "grade": "양호", "color": "green"},
                "issues": [],
                "sta_diags": [],
                "component_scores": {},
                "summary": {},
            },
        },
        "text_sections": [
            {"title": "1. 개요", "lines": ["100프레임"], "summary": "100프레임"},
        ],
    }
    path = data_dir / f"{fake_id}.json"
    path.write_text(json.dumps(result, ensure_ascii=False))
    return fake_id, path


class TestAnalysisWithData:
    def test_analysis_page(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/analysis/{fake_id}")
            assert resp.status_code == 200
            assert "test.pcap" in resp.text
            assert "Casefile 보기" in resp.text
            assert f"/analysis/{fake_id}/casefile" in resp.text
        finally:
            remove_analysis_files(path)

    def test_api_json(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}")
            assert resp.status_code == 200
            data = resp.json()
            assert data["frame_count"] == 100
        finally:
            remove_analysis_files(path)

    def test_api_text(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/text")
            assert resp.status_code == 200
            assert "100프레임" in resp.text
        finally:
            remove_analysis_files(path)

    def test_api_report_md(self):
        """마크다운 리포트 엔드포인트 — 정상 응답 + 다운로드 헤더."""
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/report.md")
            assert resp.status_code == 200
            assert "text/markdown" in resp.headers["content-type"]
            disp = resp.headers.get("content-disposition", "")
            assert "attachment" in disp
            assert f"report_{fake_id}" in disp
            assert resp.text.startswith("# WLAN Pcap 종합 분석 리포트")
            assert "test.pcap" in resp.text
        finally:
            remove_analysis_files(path)

    def test_api_report_md_not_found(self):
        resp = client.get("/api/analysis/nonexistent_id_12345/report.md")
        assert resp.status_code == 404

    def test_api_report_md_invalid_id(self):
        resp = client.get("/api/analysis/bad..id/report.md")
        assert resp.status_code == 400

    def test_delete(self):
        fake_id, path = _create_fake_analysis()
        resp = client.delete(f"/api/analysis/{fake_id}")
        assert resp.status_code == 200
        assert not path.exists()

    def test_api_casefile_json(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/casefile")
            assert resp.status_code == 200
            data = resp.json()
            assert data["schema_version"] == "1.0"
            assert data["analysis_id"] == fake_id
            assert data["incident_id"].startswith(f"{fake_id}:")
            assert "ping" in data
            assert "layers" in data
        finally:
            remove_analysis_files(path)

    def test_api_casefile_text(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/casefile/text")
            assert resp.status_code == 200
            assert fake_id in resp.text
        finally:
            remove_analysis_files(path)

    def test_api_casefile_invalid_incident(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(
                f"/api/analysis/{fake_id}/casefile?incident_id=bad-incident"
            )
            assert resp.status_code == 404
            assert resp.json()["code"] == "INCIDENT_NOT_FOUND"
        finally:
            remove_analysis_files(path)

    def test_api_casefile_unavailable_without_timeout(self):
        fake_id, path = _create_fake_analysis(with_timeout=False)
        try:
            resp = client.get(f"/api/analysis/{fake_id}/casefile")
            assert resp.status_code == 422
            assert resp.json()["code"] == "CASEFILE_UNAVAILABLE"
        finally:
            remove_analysis_files(path)

    def test_index_lists_analyses(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get("/")
            assert resp.status_code == 200
            assert "test.pcap" in resp.text
        finally:
            remove_analysis_files(path)


class TestAiPromptRoamingPolicy:
    """내보내는 AI 프롬프트도 분석 당시 로밍 정책과 일치해야 한다."""

    def test_legacy_prompt_endpoints_use_pcap_total_policy(self):
        fake_id, path = _create_fake_analysis()
        try:
            json_resp = client.get(f"/api/ai/prompt/{fake_id}")
            assert json_resp.status_code == 200
            assert "구버전 저장 결과 정책" in json_resp.json()["system"]
            assert "STA 체감값으로 재판정하지 않음" in json_resp.json()["system"]

            text_resp = client.get(f"/api/ai/prompt/{fake_id}/text")
            assert text_resp.status_code == 200
            assert "구버전 저장 결과 정책" in text_resp.text
            assert "STA 로그 매칭 시 ROAM 명령" not in text_resp.text
        finally:
            remove_analysis_files(path)

    def test_new_prompt_endpoints_use_sta_first_policy(self):
        fake_id, path = _create_fake_analysis()
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
            result["structured"]["roaming"]["slow_policy"] = STA_SLOW_POLICY
            path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")

            json_resp = client.get(f"/api/ai/prompt/{fake_id}")
            assert json_resp.status_code == 200
            system = json_resp.json()["system"]
            assert "STA 로그 매칭 시 ROAM 명령→CONNECTED >150ms" in system
            assert "로그 미매칭 시 pcap Auth→4-way 완료 >100ms" in system
            assert "구버전 저장 결과 정책" not in system

            text_resp = client.get(f"/api/ai/prompt/{fake_id}/text")
            assert text_resp.status_code == 200
            assert "STA 로그 매칭 시 ROAM 명령→CONNECTED >150ms" in text_resp.text
        finally:
            remove_analysis_files(path)


class TestSettingsPost:
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))

    def test_save_settings(self, config_file):
        resp = self.client.post(
            "/settings",
            data={
                "tshark_path": "",
                "ai_provider": "claude",
                "ai_api_key": "",
                "ai_model": "claude-sonnet-4-6",
                "ai_auto_review": "",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert json.loads(config_file.read_text(encoding="utf-8"))["ai_provider"] == "claude"

    def test_blank_provider_and_model_are_saved(self, config_file):
        """화면의 "비활성화"와 비운 모델 칸은 빈 값으로 온다. 이전 값이 남으면 안 된다."""
        config_file.write_text(
            json.dumps({"ai_provider": "claude", "ai_model": "m1", "ai_api_key": "k1"}),
            encoding="utf-8",
        )
        resp = self.client.post(
            "/settings",
            data={"ai_provider": "", "ai_api_key": "", "ai_model": ""},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        saved = json.loads(config_file.read_text(encoding="utf-8"))
        assert (saved["ai_provider"], saved["ai_model"]) == ("", "")
        assert saved["ai_api_key"] == "k1"  # 키는 비워 두면 기존 값 유지


class TestSafeFilenameId:
    def test_filters_special_chars(self):
        from routes.analysis import _safe_filename_id

        assert _safe_filename_id("abc!@#def") == "abcdef"

    def test_truncates_to_64(self):
        from routes.analysis import _safe_filename_id

        assert len(_safe_filename_id("a" * 100)) == 64

    def test_empty_falls_back(self):
        from routes.analysis import _safe_filename_id

        assert _safe_filename_id("///") == "analysis"

    def test_keeps_underscore_hyphen(self):
        from routes.analysis import _safe_filename_id

        assert _safe_filename_id("ab_c-1") == "ab_c-1"

    def test_non_ascii_filtered(self):
        """한글 등 비ASCII 제거 — Content-Disposition 헤더(latin-1) 500 방지.

        analysis_id는 pcap 파일명 stem을 포함하므로 한글 파일명 업로드 시
        실제로 도달하는 경로다 (str.isalnum()은 한글에도 True).
        """
        from routes.analysis import _safe_filename_id

        assert _safe_filename_id("1700000000_샘플_검증_ab12cd34") == (
            "1700000000___ab12cd34"
        )
        assert _safe_filename_id("한글만") == "analysis"


class TestReportPrintView:
    def test_print_view_ok(self):
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/analysis/{fake_id}/report")
            assert resp.status_code == 200
            assert "text/html" in resp.headers["content-type"]
            assert "WLAN Pcap 종합 분석 리포트" in resp.text
            assert "@page" in resp.text
        finally:
            remove_analysis_files(path)

    def test_print_view_not_found(self):
        resp = client.get("/analysis/nonexistent_id_12345/report")
        assert resp.status_code == 404

    def test_print_view_invalid_id(self):
        resp = client.get("/analysis/bad..id/report")
        assert resp.status_code == 400


class TestReportPdf:
    """report.pdf — 전 케이스가 playwright 미설치 CI에서도 실행 가능 (monkeypatch)."""

    def test_pdf_unavailable_501(self, monkeypatch):
        import routes.analysis as analysis_routes

        monkeypatch.setattr(analysis_routes, "is_pdf_available", lambda: False)
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/report.pdf")
            assert resp.status_code == 501
            data = resp.json()
            assert data["code"] == "PDF_EXPORT_UNAVAILABLE"
            assert data["hint"]
        finally:
            remove_analysis_files(path)

    def test_pdf_success(self, monkeypatch):
        import routes.analysis as analysis_routes

        monkeypatch.setattr(analysis_routes, "is_pdf_available", lambda: True)
        monkeypatch.setattr(
            analysis_routes, "render_pdf_from_html", lambda html: b"%PDF-1.4 fake"
        )
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/report.pdf")
            assert resp.status_code == 200
            assert resp.headers["content-type"] == "application/pdf"
            disp = resp.headers.get("content-disposition", "")
            assert "attachment" in disp
            assert f"report_{fake_id}.pdf" in disp
            assert resp.content.startswith(b"%PDF")
        finally:
            remove_analysis_files(path)

    def test_pdf_render_failed_500(self, monkeypatch):
        import routes.analysis as analysis_routes
        from analyzer.web.pdf import PdfRenderError

        monkeypatch.setattr(analysis_routes, "is_pdf_available", lambda: True)

        def _boom(html):
            raise PdfRenderError("chromium not found")

        monkeypatch.setattr(analysis_routes, "render_pdf_from_html", _boom)
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/api/analysis/{fake_id}/report.pdf")
            assert resp.status_code == 500
            assert resp.json()["code"] == "PDF_RENDER_FAILED"
        finally:
            remove_analysis_files(path)

    def test_pdf_not_found(self):
        resp = client.get("/api/analysis/nonexistent_id_12345/report.pdf")
        assert resp.status_code == 404

    def test_pdf_invalid_id(self):
        resp = client.get("/api/analysis/bad..id/report.pdf")
        assert resp.status_code == 400


class TestAnalysisPagePdfButton:
    """{% if pdf_available %} 템플릿 분기 — 양쪽 모두 결정적으로 검증."""

    def test_pdf_button_visible_when_available(self, monkeypatch):
        import routes.analysis as analysis_routes

        monkeypatch.setattr(analysis_routes, "is_pdf_available", lambda: True)
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/analysis/{fake_id}")
            assert resp.status_code == 200
            assert "PDF 다운로드" in resp.text
            assert "인쇄용 리포트" in resp.text
            assert f"/analysis/{fake_id}/report" in resp.text
        finally:
            remove_analysis_files(path)

    def test_pdf_button_hidden_when_unavailable(self, monkeypatch):
        import routes.analysis as analysis_routes

        monkeypatch.setattr(analysis_routes, "is_pdf_available", lambda: False)
        fake_id, path = _create_fake_analysis()
        try:
            resp = client.get(f"/analysis/{fake_id}")
            assert resp.status_code == 200
            assert "PDF 다운로드" not in resp.text
            assert "인쇄용 리포트" in resp.text
        finally:
            remove_analysis_files(path)


class TestJobIdSanitize:
    def test_valid_ids_pass(self):
        assert _sanitize_job_id("abcd1234") == "abcd1234"
        assert _sanitize_job_id("a-b_C-1234567") == "a-b_C-1234567"
        assert _sanitize_job_id("  pad12345  ") == "pad12345"  # strip 후 유효

    def test_invalid_ids_rejected(self):
        assert _sanitize_job_id("") == ""
        assert _sanitize_job_id("short") == ""       # 8자 미만
        assert _sanitize_job_id("x" * 65) == ""      # 64자 초과
        assert _sanitize_job_id("bad id!@#") == ""   # 공백/특수문자


class TestPerJobCancelIsolation:
    """진행률/취소가 본인 job에만 적용되는지(동시 사용자 간섭 방지) 회귀 가드."""

    A = "jobAAA1111"
    B = "jobBBB2222"

    def _inject(self, jid, pct=0, msg=""):
        with _jobs_lock:
            _jobs[jid] = {
                "msg": msg, "pct": pct, "active": True, "created": 0.0,
                "cancel": threading.Event(), "tmp": "/tmp/none",
            }

    def teardown_method(self):
        with _jobs_lock:
            _jobs.pop(self.A, None)
            _jobs.pop(self.B, None)

    def test_per_job_cancel_targets_only_own_job(self):
        self._inject(self.A)
        self._inject(self.B)
        resp = client.post(f"/api/cancel/{self.A}")
        assert resp.status_code == 200
        with _jobs_lock:
            assert _jobs[self.A]["cancel"].is_set()       # 본인만 취소
            assert not _jobs[self.B]["cancel"].is_set()   # 타인 분석 보존

    def test_per_job_progress_returns_own_job(self):
        self._inject(self.A, pct=42, msg="진행 중")
        self._inject(self.B, pct=99, msg="다른 사용자")
        resp = client.get(f"/api/progress/{self.A}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["pct"] == 42 and body["msg"] == "진행 중"

    def test_per_job_cancel_unknown_returns_404(self):
        resp = client.post("/api/cancel/nonexistent-job-xyz")
        assert resp.status_code == 404

    def test_legacy_cancel_all_still_cancels_all(self):
        """하위호환 전역 /api/cancel은 의도적으로 모든 active job을 취소한다."""
        self._inject(self.A)
        self._inject(self.B)
        resp = client.post("/api/cancel")
        assert resp.status_code == 200
        with _jobs_lock:
            assert _jobs[self.A]["cancel"].is_set()
            assert _jobs[self.B]["cancel"].is_set()
