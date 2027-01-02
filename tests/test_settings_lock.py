"""설정은 서버 PC에서 연 화면이나 관리자 비밀번호로만 바뀐다 (보안).

결과 보기와 업로드는 누구에게나 열려 있는 도구라, AI 키와 프로바이더를 바꾸는 길만 잠근다.
"""
import asyncio
import json

import httpx
import pytest
from fastapi import Request
from fastapi.testclient import TestClient

import config
from app import app
from routes import settings

LOCAL = ("127.0.0.1", 50000)
REMOTE = ("192.0.2.7", 50000)
SERVER = "http://127.0.0.1:8000"
FORM = {"ai_provider": "claude", "ai_api_key": "new-key", "ai_model": "m2"}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch, config_file):
    monkeypatch.delenv("PCAP_ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(settings, "WRONG_PASSWORD_DELAY_SEC", 0)
    config_file.write_text(json.dumps({"ai_provider": "", "ai_api_key": "old-key"}), encoding="utf-8")


def _post(config_file, client=REMOTE, base=SERVER, headers=None, **extra):
    web = TestClient(app, base_url=base, client=client)
    resp = web.post("/settings", data={**FORM, **extra}, headers=headers or {}, follow_redirects=False)
    changed = json.loads(config_file.read_text(encoding="utf-8"))["ai_api_key"] == "new-key"
    assert resp.status_code == (303 if changed else 403)
    return changed


def _page(client=REMOTE, base=SERVER):
    return TestClient(app, base_url=base, client=client).get("/settings").text


class TestWithoutPassword:
    @pytest.mark.parametrize("client, base", [
        (LOCAL, SERVER), (LOCAL, "http://localhost:8000"), (("::ffff:127.0.0.1", 50000), SERVER),
    ])
    def test_screen_opened_on_the_server_can_save(self, config_file, client, base):
        assert _post(config_file, client, base, {"origin": base})

    @pytest.mark.parametrize("host, opened", [
        ("[::1]:8000", True), ("[::1", False), ("", False),
        ("127.0.0.1.evil.invalid:8000", False), ("127.0.0.1@evil.invalid", False),
    ])
    def test_odd_host_headers(self, host, opened):
        request = Request({"type": "http", "scheme": "http", "path": "/settings", "query_string": b"",
                           "client": ("::1", 50000), "server": ("::1", 8000),
                           "headers": [(b"host", host.encode())]})
        assert settings._opened_on_server(request) is opened

    def test_command_line_on_the_server_can_save(self, config_file):
        """주소창이 없는 도구는 Origin을 보내지 않는다."""
        assert _post(config_file, LOCAL)

    @pytest.mark.parametrize("client, base", [
        (REMOTE, "http://192.0.2.1:8000"), (REMOTE, SERVER),
        (("192.0.2.1", 50000), "http://192.0.2.1:8000"), (("host.invalid", 1), SERVER),
    ])
    def test_other_computers_cannot_save(self, config_file, client, base):
        assert not _post(config_file, client, base)

    @pytest.mark.parametrize("origin", ["http://evil.invalid", "http://127.0.0.1:9999", "null"])
    def test_other_sites_open_on_the_server_cannot_save(self, config_file, origin):
        assert not _post(config_file, LOCAL, headers={"origin": origin})

    def test_name_pointing_at_the_server_cannot_save(self, config_file):
        """남의 도메인이 127.0.0.1을 가리키게 바뀌면 출처와 호스트가 서로 같아 보인다."""
        name = "http://evil.invalid:8000"
        assert not _post(config_file, LOCAL, name, {"origin": name})

    def test_password_sent_but_not_configured_does_not_open(self, config_file):
        assert not _post(config_file, admin_password="")
        assert not _post(config_file, admin_password="guess")

    def test_page_says_where_it_can_be_changed(self):
        remote, local = _page(), _page(LOCAL)
        assert "http://localhost:8000/settings" in remote and "PCAP_ADMIN_PASSWORD" in remote
        assert "<fieldset disabled" in remote and 'type="submit"' not in remote
        assert "<fieldset disabled" not in local and 'type="submit"' in local
        assert 'name="admin_password"' not in remote + local
        assert "https://localhost:8443/settings" in _page(base="https://10.0.0.5:8443")


class TestWithPassword:
    @pytest.fixture(params=["env", "file"], autouse=True)
    def password(self, request, monkeypatch, config_file):
        if request.param == "env":
            monkeypatch.setenv("PCAP_ADMIN_PASSWORD", "비밀 pw")
        else:
            config_file.write_text(json.dumps({"ai_api_key": "old-key", "admin_password": "비밀 pw"}), encoding="utf-8")

    def test_right_password_saves_from_anywhere(self, config_file):
        assert _post(config_file, admin_password="비밀 pw")

    @pytest.mark.parametrize("given", ["", "비밀", "비밀 pw2"])
    @pytest.mark.parametrize("client", [LOCAL, REMOTE])
    def test_wrong_password_saves_nothing(self, config_file, client, given):
        """비밀번호를 정했으면 서버 PC에서도 묻는다. 중계 서버 뒤에서는 모두가 서버 PC로 보인다."""
        assert not _post(config_file, client, admin_password=given)

    def test_page_asks_for_it_and_never_shows_it(self):
        page = _page()
        assert 'name="admin_password"' in page and "<fieldset disabled" not in page
        assert "비밀 pw" not in page

    def test_saving_keeps_the_password(self, config_file):
        before = json.loads(config_file.read_text(encoding="utf-8")).get("admin_password")
        assert _post(config_file, admin_password="비밀 pw")
        assert json.loads(config_file.read_text(encoding="utf-8")).get("admin_password") == before

    def test_refused_form_keeps_what_was_typed_except_secrets(self):
        web = TestClient(app, base_url=SERVER, client=REMOTE)
        page = web.post("/settings", data={**FORM, "admin_password": "wrong-pw", "max_upload_mb": "77"}).text
        assert 'value="m2"' in page and 'value="77"' in page
        assert "new-key" not in page and "wrong-pw" not in page


def test_wrong_passwords_are_slowed_down(monkeypatch, config_file):
    waited = []

    async def sleep(seconds):
        waited.append(seconds)
    monkeypatch.setenv("PCAP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(settings, "WRONG_PASSWORD_DELAY_SEC", 1)
    monkeypatch.setattr(settings.asyncio, "sleep", sleep)
    assert not _post(config_file, admin_password="x") and waited == [1]
    assert _post(config_file, admin_password="pw") and waited == [1]


def test_wrong_passwords_from_others_do_not_delay_the_administrator(monkeypatch, config_file):
    """한 줄로 세우면 아무나 틀린 비밀번호를 쌓아 관리자의 저장을 늦출 수 있다."""
    monkeypatch.setenv("PCAP_ADMIN_PASSWORD", "pw")
    monkeypatch.setattr(settings, "WRONG_PASSWORD_DELAY_SEC", 0.3)

    async def post(client, password):
        transport = httpx.ASGITransport(app=app, client=client)
        async with httpx.AsyncClient(transport=transport, base_url=SERVER) as web:
            return (await web.post("/settings", data={"admin_password": password})).status_code

    async def run():
        done = []

        async def track(name, client, password):
            done.append((name, await post(client, password)))
        guesses = [asyncio.create_task(track(f"guess{i}", REMOTE, "x")) for i in range(3)]
        await asyncio.sleep(0.05)
        same = asyncio.create_task(track("same", REMOTE, "pw"))
        await track("admin", ("192.0.2.9", 50000), "pw")
        await asyncio.gather(*guesses, same)
        return done

    done = asyncio.run(run())
    assert done[0] == ("admin", 303)
    # 같은 주소에서는 한 번에 하나씩이라 빠르게 넣어 볼 수 없다.
    assert done[-1] == ("same", 303) and len(settings._password_checks) == 0


BROKEN = [b'{"admin_password": "pw", "ai_api_key": "old-key",}', b'["admin_password"]', b"\xff\xfe{}", b""]


class TestUnreadableSettingsFile:
    """읽지 못한 파일을 비밀번호가 없는 것으로 보면 잠금이 풀리고, 저장하면 비밀번호와 키가 지워진다."""

    @pytest.fixture(params=BROKEN, autouse=True)
    def broken(self, request, config_file):
        config_file.write_bytes(request.param)
        return request.param

    @pytest.mark.parametrize("password", [None, "env-pw"])
    def test_nothing_is_saved_and_the_file_stays(self, monkeypatch, config_file, broken, password):
        if password:
            monkeypatch.setenv("PCAP_ADMIN_PASSWORD", password)
        web = TestClient(app, base_url=SERVER, client=LOCAL)
        resp = web.post("/settings", data={**FORM, "admin_password": password or ""}, follow_redirects=False)
        assert resp.status_code == 403 and "설정 파일을 읽을 수 없어" in resp.text
        assert "API 키를 새로 적었다면 다시 적어 주세요." in resp.text
        assert config_file.read_bytes() == broken

    def test_page_says_so(self):
        page = _page(LOCAL)
        assert "설정 파일을 읽을 수 없어" in page and "<fieldset disabled" in page

    def test_no_other_code_overwrites_it(self, config_file, broken):
        with pytest.raises(ValueError):
            config.set_values({"ai_model": "m2"})
        assert config_file.read_bytes() == broken


def test_file_saved_by_notepad_keeps_its_password(config_file):
    """메모장의 "UTF-8(BOM)"은 파일 앞에 안 보이는 표시를 붙인다."""
    config_file.write_bytes(b'\xef\xbb\xbf{"admin_password": "pw", "ai_api_key": "old-key"}')
    web = TestClient(app, base_url=SERVER, client=LOCAL)
    assert web.post("/settings", data=FORM, follow_redirects=False).status_code == 403
    assert web.post("/settings", data={**FORM, "admin_password": "pw"}, follow_redirects=False).status_code == 303
    assert json.loads(config_file.read_text(encoding="utf-8"))["admin_password"] == "pw"


def test_viewing_results_stays_open(config_file):
    web = TestClient(app, base_url="http://192.0.2.1:8000", client=REMOTE)
    assert web.get("/").status_code == 200
    assert web.get("/settings").status_code == 200
