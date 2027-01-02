"""app.py __main__ 블록 env override 동작 검증."""
import os
import re
import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest


def test_run_dev_server_defaults(monkeypatch):
    """env 미설정 시 host=0.0.0.0, port=8000, reload=True."""
    monkeypatch.delenv("PCAP_HOST", raising=False)
    monkeypatch.delenv("PCAP_PORT", raising=False)
    monkeypatch.delenv("PCAP_DEV_RELOAD", raising=False)

    import app
    with mock.patch.object(app.uvicorn, "run") as mock_run:
        app._run_dev_server()
        kwargs = mock_run.call_args.kwargs
        assert kwargs["host"] == "0.0.0.0"
        assert kwargs["port"] == 8000
        assert kwargs["reload"] is True


def test_run_dev_server_env_override(monkeypatch):
    """PCAP_HOST/PORT/DEV_RELOAD가 우선."""
    monkeypatch.setenv("PCAP_HOST", "127.0.0.1")
    monkeypatch.setenv("PCAP_PORT", "9000")
    monkeypatch.setenv("PCAP_DEV_RELOAD", "false")

    import app
    with mock.patch.object(app.uvicorn, "run") as mock_run:
        app._run_dev_server()
        kwargs = mock_run.call_args.kwargs
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9000
        assert kwargs["reload"] is False


def test_run_dev_server_reload_case_insensitive(monkeypatch):
    """PCAP_DEV_RELOAD는 대소문자 무관."""
    monkeypatch.setenv("PCAP_DEV_RELOAD", "FALSE")
    import app
    with mock.patch.object(app.uvicorn, "run") as mock_run:
        app._run_dev_server()
        assert mock_run.call_args.kwargs["reload"] is False


CERT, KEY = "PCAP_SSL_CERTFILE", "PCAP_SSL_KEYFILE"


@pytest.fixture
def pem(tmp_path, monkeypatch):
    """시험할 때마다 openssl로 인증서와 키를 만든다 — 저장소에 키를 두지 않는다."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    monkeypatch.delenv(CERT, raising=False)
    monkeypatch.delenv(KEY, raising=False)

    def make(name):
        cert, key = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", f"/CN={name}", "-keyout", key, "-out", cert], check=True, capture_output=True)
        return str(cert), str(key)
    return make


def _start(monkeypatch, **env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    import app
    with mock.patch.object(app.uvicorn, "run") as run:
        app._run_dev_server()
    return run.call_args.kwargs


def test_certificate_turns_https_on(monkeypatch, pem):
    cert, key = pem("server")
    kwargs = _start(monkeypatch, **{CERT: cert, KEY: f" {key} "})
    assert (kwargs["ssl_certfile"], kwargs["ssl_keyfile"]) == (cert, key)


@pytest.mark.parametrize("values", [{}, {CERT: "", KEY: " "}])
def test_without_certificate_it_stays_http(monkeypatch, pem, values):
    assert not [name for name in _start(monkeypatch, **values) if name.startswith("ssl")]


def test_unusable_certificate_stops_the_server(monkeypatch, pem, tmp_path):
    """HTTPS를 켜려던 서버가 조용히 HTTP로 뜨면 암호가 그대로 망에 나간다."""
    cert, key = pem("server")
    _, other = pem("other")
    locked = str(tmp_path / "locked.key")
    subprocess.run(["openssl", "rsa", "-aes128", "-passout", "pass:abcd", "-in", key, "-out", locked],
                   check=True, capture_output=True)
    for pair, told in [((cert, ""), KEY), (("", key), CERT), ((cert, str(tmp_path / "no.key")), "no.key"),
                       ((cert, other), other), ((cert, locked), "암호")]:
        with pytest.raises(SystemExit) as stopped:
            _start(monkeypatch, **{CERT: pair[0], KEY: pair[1]})
        assert "HTTPS" in str(stopped.value) and told in str(stopped.value)


@pytest.mark.skipif(os.name != "posix", reason="run.sh는 Linux와 macOS용이다")
@pytest.mark.parametrize("env, scheme", [("", "http"), ("PCAP_SSL_CERTFILE=cert.pem\nPCAP_SSL_KEYFILE=key.pem\n", "https")])
def test_run_script_shows_the_address_that_works(tmp_path, monkeypatch, env, scheme):
    monkeypatch.delenv(CERT, raising=False)
    shutil.copy(Path(__file__).parent.parent / "scripts/release-templates/run.sh", tmp_path)
    (tmp_path / ".venv/bin").mkdir(parents=True)
    (tmp_path / ".venv/bin/python").write_text("#!/bin/sh\n")
    (tmp_path / ".venv/bin/python").chmod(0o755)
    (tmp_path / ".venv/bin/activate").write_text(f'PATH="{tmp_path}/.venv/bin:$PATH"\n')
    (tmp_path / ".env").write_text(env)
    out = subprocess.run(["bash", tmp_path / "run.sh"], capture_output=True, text=True, check=True).stdout
    assert f"   {scheme}://localhost:8000\n" in out and f"{'https' if scheme == 'http' else 'http'}://" not in out


@pytest.mark.parametrize("env, scheme", [({}, "http"), ({CERT: "cert.pem"}, "https")])
def test_windows_script_shows_the_address_that_works(env, scheme):
    """배너에 쓰이는 `set`, `if defined`, `echo` 줄만 cmd.exe와 같은 뜻으로 따라간다."""
    values, shown = {"LAN_IP": "10.0.0.5", **env}, []
    for line in (Path(__file__).parent.parent / "scripts/release-templates/run.bat").read_text().splitlines():
        if found := re.fullmatch(r"if (not )?defined (\w+) (.+)", line):
            if (found[2] in values) is bool(found[1]):
                continue
            line = found[3]
        if found := re.fullmatch(r"set (\w+)=(.*)", line):
            values[found[1]] = found[2]
        elif line.startswith("echo "):
            shown.append(re.sub(r"!(\w+)!", lambda name: values.get(name[1], ""), line.removeprefix("echo ")))
    assert f"   {scheme}://localhost:8000" in shown and f"   {scheme}://10.0.0.5:8000  ^(LAN^)" in shown
