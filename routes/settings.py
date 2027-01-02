"""시스템/AI 설정 페이지.

보기는 누구나 할 수 있지만 저장은 관리자 비밀번호가 맞아야 한다. 비밀번호를 정하지
않았으면 서버 PC에서 연 화면에서만 저장할 수 있다.
"""
import asyncio
import hmac
import ipaddress
import os

from urllib.parse import urlparse
from weakref import WeakValueDictionary

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

import config

router = APIRouter()
templates = Jinja2Templates(directory="templates")

WRONG_PASSWORD_DELAY_SEC = 1
#: 접속 주소마다 한 줄 — 남이 틀린 비밀번호를 쌓아도 관리자는 기다리지 않는다.
_password_checks: WeakValueDictionary = WeakValueDictionary()


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def _opened_on_server(request: Request) -> bool:
    """서버 PC에서 연 이 프로그램의 화면이 보낸 요청인가.

    접속 주소만으로는 부족하다. 서버 PC의 브라우저로 연 다른 웹사이트가 보낸 요청도
    같은 주소에서 오므로, 주소창의 호스트와 요청을 보낸 사이트까지 본다.
    """
    host = request.headers.get("host", "")
    try:
        name = urlparse(f"//{host}").hostname or ""
    except ValueError:
        return False
    client = request.client.host if request.client else ""
    if not (_is_loopback(client) and _is_loopback(name)):
        return False
    origin = request.headers.get("origin")
    return origin is None or origin == f"{request.url.scheme}://{host}"


async def _password_matches(request: Request, given: str, expected: str) -> bool:
    """주소마다 한 번에 하나씩 확인하고, 틀리면 늦게 답해 빠르게 넣어 보지 못하게 한다."""
    client = request.client.host if request.client else ""
    check = _password_checks.setdefault(client, asyncio.Lock())
    async with check:
        if hmac.compare_digest(given.encode(), expected.encode()):
            return True
        await asyncio.sleep(WRONG_PASSWORD_DELAY_SEC)
        return False


def _safe_next(url: str) -> str:
    """오픈 리다이렉트 방지: 같은 호스트의 경로만 허용. 그 외엔 '/'."""
    if not url:
        return "/"
    parsed = urlparse(url)
    # 외부 호스트로의 리다이렉트 차단
    if parsed.scheme and parsed.netloc:
        return parsed.path or "/" if not parsed.netloc else "/"
    path = parsed.path or "/"
    if not path.startswith("/"):
        return "/"
    if path.startswith("/settings"):
        return "/"
    return path + (("?" + parsed.query) if parsed.query else "")


def _render(request: Request, next_url: str, error: str = "", typed: dict | None = None, status: int = 403):
    cfg = config.get_all()
    needs_password = bool(config.admin_password())
    readable = config.is_file_readable()
    port = (request.scope.get("server") or ("", ""))[1]
    return templates.TemplateResponse(request, "settings.html", {
        "tshark": config.detect_tshark(),
        "config": {**cfg, **(typed or {})},
        "ai_api_key_hint": config.mask_secret(cfg.get("ai_api_key", "")),
        "offline_assets": config.is_offline_assets(),
        "default_max_upload_mb": config.DEFAULT_MAX_UPLOAD_SIZE // (1024 * 1024),
        "current_max_upload_mb": config.max_upload_size() // (1024 * 1024),
        "env_max_upload_mb": os.environ.get("PCAP_MAX_UPLOAD_MB", "").strip(),
        "next_url": _safe_next(next_url),
        "needs_password": needs_password,
        "readable": readable,
        "can_save": readable and (needs_password or _opened_on_server(request)),
        "local_url": f"{request.url.scheme}://localhost:{port}/settings",
        # 키 칸은 비어서 다시 나온다 — 저장하지 못한 이유가 무엇이든 새 키는 남지 않는다.
        "error": error and f"{error} API 키를 새로 적었다면 다시 적어 주세요.",
    }, status_code=status if error else 200)


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, next: str = ""):
    # ?next= 쿼리 우선, 없으면 Referer에서 추출
    next_url = next.strip()
    if not next_url:
        referer = request.headers.get("referer", "")
        if referer:
            parsed = urlparse(referer)
            if parsed.path and not parsed.path.startswith("/settings"):
                next_url = parsed.path + (("?" + parsed.query) if parsed.query else "")
    return _render(request, next_url)


@router.post("/settings")
async def save_settings(
    request: Request,
    admin_password: str = Form(""),
    ai_provider: str = Form(""),
    ai_api_key: str = Form(""),
    ai_model: str = Form(""),
    ai_auto_review: str = Form(""),
    ui_offline_assets: str = Form(""),
    max_upload_mb: str = Form(""),
    next: str = Form(""),
):
    # 체크박스는 체크 시 'true'만 전송하고 해제 시 아무것도 안 보낸다(→ '').
    # offline 기본값 정책상, 해제를 명시적 'false'로 저장해야 CDN(online)으로 전환된다.
    values = {
        "ai_provider": ai_provider,
        "ai_model": ai_model,
        "ai_auto_review": ai_auto_review,
        "ui_offline_assets": "true" if ui_offline_assets == "true" else "false",
        "max_upload_mb": max_upload_mb.strip(),
    }
    if not config.is_file_readable():
        return _render(request, next, "설정을 저장하지 않았습니다.", values)
    expected = config.admin_password()
    if expected:
        if not await _password_matches(request, admin_password, expected):
            return _render(request, next, "관리자 비밀번호가 맞지 않아 저장하지 않았습니다.", values)
    elif not _opened_on_server(request):
        return _render(request, next, "이 화면에서는 설정을 바꿀 수 없어 저장하지 않았습니다.", values)

    # tshark_path는 받지 않는다. 웹에서 실행 파일 경로를 바꾸면 접속자가 서버에서
    # 임의의 프로그램을 실행할 수 있다.
    # 빈 프로바이더는 "비활성화", 빈 모델은 기본 모델이라는 뜻이므로 그대로 저장한다.
    if ai_api_key:
        values["ai_api_key"] = ai_api_key
    try:
        config.set_values(values)
    except OSError:
        return _render(request, next, "설정 파일에 쓸 수 없어 저장하지 못했습니다. 서버의 config.local.json과 "
                                      "그 폴더의 쓰기 권한과 디스크 여유를 확인하세요.", values, status=500)
    return RedirectResponse(_safe_next(next), status_code=303)
