"""웹 설정으로 실행 파일 경로를 바꿀 수 없음을 고정한다.

로그인이 없는 화면이라, 여기서 받은 값이 실행 파일 경로가 되면 접속자가 서버에서
임의의 프로그램을 실행할 수 있다. 경로는 환경변수와 config.local.json으로만 받는다.
"""
import json
import os

import pytest
from fastapi.testclient import TestClient

from app import app

# 설정을 저장할 수 있는 서버 PC의 화면으로 접속한다.
client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000), raise_server_exceptions=False)

FORM = {"ai_provider": "", "ai_api_key": "", "ai_model": "", "ai_auto_review": ""}
EMPTY_PCAP = (
    b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 8 + b"\xff\xff\x00\x00\x69\x00\x00\x00"
)


@pytest.fixture
def marker_program(tmp_path):
    """실행되면 표식 파일을 남기는 프로그램."""
    marker = tmp_path / "executed"
    program = tmp_path / "program.sh"
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    program.chmod(0o755)
    return program, marker


@pytest.mark.skipif(os.name == "nt", reason="실행 권한 비트가 있는 셸 스크립트를 쓴다")
def test_posted_program_is_not_executed_on_upload(config_file, marker_program):
    program, marker = marker_program
    client.post("/settings", data={**FORM, "tshark_path": str(program)}, follow_redirects=False)
    client.post("/api/upload", files=[("file", ("a.pcap", EMPTY_PCAP, "application/octet-stream"))])
    assert not marker.exists()


@pytest.mark.skipif(os.name == "nt", reason="실행 권한 비트가 있는 셸 스크립트를 쓴다")
def test_program_from_config_file_is_executed_on_upload(config_file, marker_program):
    """위 시험의 대조군이자 보존 확인: 설정 파일의 경로는 업로드 때 실행된다."""
    program, marker = marker_program
    config_file.write_text(json.dumps({"tshark_path": str(program)}), encoding="utf-8")
    client.post("/api/upload", files=[("file", ("a.pcap", EMPTY_PCAP, "application/octet-stream"))])
    assert marker.exists()


def test_saving_settings_keeps_path_from_config_file(config_file):
    config_file.write_text(json.dumps({"tshark_path": "/opt/ws/tshark"}), encoding="utf-8")
    resp = client.post(
        "/settings",
        data={**FORM, "ai_model": "m1", "tshark_path": "/tmp/other"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    saved = json.loads(config_file.read_text(encoding="utf-8"))
    assert saved["tshark_path"] == "/opt/ws/tshark"
    assert saved["ai_model"] == "m1"


def test_settings_page_has_no_path_input(config_file):
    resp = client.get("/settings")
    assert resp.status_code == 200
    assert 'name="tshark_path"' not in resp.text
