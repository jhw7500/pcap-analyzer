"""WLAN Pcap Analyzer 로컬 웹 대시보드."""
import os
import ssl

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import config
from analyzer.core.extractor import detect_tshark_version
from routes.upload import router as upload_router
from routes.analysis import router as analysis_router
from routes.settings import router as settings_router
from routes.ai_review import router as ai_review_router

app = FastAPI(title="WLAN Pcap Analyzer")

# 분석 페이지는 structured 전체를 HTML에 인라인해 2시간 캡처에서 34MB 단일
# 문서가 된다. 초당 시계열·ping 전수목록 같은 반복 구조라 압축률이 매우 높아
# (실측 gzip -6 기준 1/10 수준) 원격 접속에서 전송량이 결정적으로 줄어든다.
# compresslevel은 starlette 기본값 9 대신 6 — 34MB를 매 요청 압축하는 비용이
# 응답 경로에 그대로 실리므로 비율 대비 CPU가 유리한 지점을 택했다.
app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=6)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

app.include_router(upload_router)
app.include_router(analysis_router)
app.include_router(settings_router)
app.include_router(ai_review_router)


@app.middleware("http")
async def _no_cache_static(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate, max-age=0"
    return response


@app.on_event("startup")
async def startup():
    config.ensure_data_dir()
    print(f"동시 분석 상한: {config.max_concurrent_analyses()}건")
    tshark = config.detect_tshark()
    if tshark:
        info = detect_tshark_version(tshark)
        print(f"tshark 감지됨: {tshark} (버전: {info['version']})")
    else:
        print("WARNING: tshark를 찾을 수 없습니다. 환경변수 PCAP_TSHARK_PATH로 경로를 지정하세요.")


def _https_options() -> dict:
    """PCAP_SSL_CERTFILE·PCAP_SSL_KEYFILE을 정했으면 uvicorn에 넘길 값.

    쓸 수 없는 인증서면 서버를 띄우지 않는다 — HTTPS를 켠 줄 알고 암호를 HTTP로
    보내는 일이 없게.
    """
    names = ("PCAP_SSL_CERTFILE", "PCAP_SSL_KEYFILE")
    cert, key = (os.getenv(name, "").strip() for name in names)
    if not (cert or key):
        return {}
    if not (cert and key):
        raise SystemExit(f"HTTPS를 켤 수 없습니다: {names[bool(cert)]}도 지정하세요.")
    try:
        # 암호가 걸린 키면 터미널에서 묻고 기다리므로 빈 암호를 준다.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password=lambda: "")
    except OSError as exc:  # ssl.SSLError도 OSError다
        raise SystemExit(f"HTTPS를 켤 수 없습니다: 인증서 {cert} 또는 키 {key}를 쓸 수 없습니다({exc}). "
                         "두 파일이 짝이 맞는지, 키에 암호가 걸려 있지 않은지 확인하세요.") from None
    return {"ssl_certfile": cert, "ssl_keyfile": key}


def _run_dev_server():
    """개발/배포 공용 엔트리: env override 지원."""
    uvicorn.run(
        "app:app",
        host=os.getenv("PCAP_HOST", "0.0.0.0"),
        port=int(os.getenv("PCAP_PORT", "8000")),
        reload=os.getenv("PCAP_DEV_RELOAD", "true").lower() == "true",
        **_https_options(),
    )


if __name__ == "__main__":
    _run_dev_server()
