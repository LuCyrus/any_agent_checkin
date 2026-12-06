#!/usr/bin/env python3

import os
import sys
import argparse
import base64
import hashlib
import json
import tempfile
import requests
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
from cryptography.fernet import Fernet
from playwright.sync_api import sync_playwright

ANYROUTER_ACCESS_TOKEN = (os.getenv("ANYROUTER_ACCESS_TOKEN") or "").strip()
NEW_API_REFRESH = (os.getenv("NEW_API_REFRESH") or "").strip()
AUTH_STATE_FILE = os.getenv("AUTH_STATE_FILE") or ""
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN") or ""
TG_CHAT_ID = os.getenv("TG_CHAT_ID") or ""
PROXY_SERVER = (os.getenv("PROXY_SERVER") or "").strip()

SITE_URL = "https://anyrouter.top"
QUOTA_PER_DOLLAR = 500000
WAF_COOKIE_NAMES = ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]
BEIJING = ZoneInfo("Asia/Shanghai")
REFRESH_COOKIE_PATH = "/api/user/auth"


class AccessTokenScopeDenied(Exception):
    """Raised when a valid personal access token lacks the scope for an endpoint."""


def log(level: str, msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


def write_action_output(name: str, value: str):
    output_path = os.getenv("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            output.write(f"{name}={value}\n")


def auth_state_cipher() -> Fernet:
    key = hashlib.sha256(b"anyrouter-auth-state-key-v1\0" + NEW_API_REFRESH.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def load_access_token() -> str:
    if not ANYROUTER_ACCESS_TOKEN:
        return ""
    if any(character in ANYROUTER_ACCESS_TOKEN for character in "\r\n\t;=\"' "):
        raise ValueError("ANYROUTER_ACCESS_TOKEN 必须是访问令牌的纯值，不要包含 Bearer 前缀或空白字符")
    return ANYROUTER_ACCESS_TOKEN


def prepare_auth_state():
    if ANYROUTER_ACCESS_TOKEN:
        load_access_token()
        write_action_output("use-cache", "false")
        return
    if not NEW_API_REFRESH:
        raise ValueError("缺少 ANYROUTER_ACCESS_TOKEN 或 NEW_API_REFRESH")
    cache_id = hashlib.sha256(b"anyrouter-auth-state-cache-v1\0" + NEW_API_REFRESH.encode()).hexdigest()
    write_action_output("use-cache", "true")
    write_action_output("cache-prefix", f"anyrouter-auth-v1-{cache_id}-")


def load_refresh_cookie() -> str:
    if not NEW_API_REFRESH or any(character in NEW_API_REFRESH for character in "\r\n;=\"' "):
        raise ValueError("NEW_API_REFRESH 必须是 Cookie 的纯值")
    if not AUTH_STATE_FILE or not Path(AUTH_STATE_FILE).exists():
        log("INFO", "使用 NEW_API_REFRESH 初始化认证")
        return NEW_API_REFRESH

    payload = json.loads(auth_state_cipher().decrypt(Path(AUTH_STATE_FILE).read_bytes()))
    cookie = payload.get("refresh_cookie") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or payload.get("version") != 1 or not isinstance(cookie, str) or not cookie:
        raise ValueError("认证缓存格式无效")
    log("INFO", "使用加密缓存中的最新刷新 Cookie")
    return cookie


def save_refresh_cookie(session: requests.Session):
    if not AUTH_STATE_FILE:
        log("WARN", "未配置 AUTH_STATE_FILE，本次轮换后的 Cookie 不会在下次运行中保留")
        return
    cookie = session.cookies.get("new_api_refresh", domain="anyrouter.top", path=REFRESH_COOKIE_PATH)
    if not isinstance(cookie, str) or not cookie:
        raise ValueError("刷新响应未保留有效的 new_api_refresh Cookie")
    encrypted = auth_state_cipher().encrypt(json.dumps({"version": 1, "refresh_cookie": cookie}).encode())
    state_path = Path(AUTH_STATE_FILE)
    state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=state_path.parent, delete=False) as output:
            temporary_path = Path(output.name)
            output.write(encrypted)
        temporary_path.chmod(0o600)
        temporary_path.replace(state_path)
    finally:
        if temporary_path:
            temporary_path.unlink(missing_ok=True)
    write_action_output("auth-state-saved", "true")
    log("INFO", "已加密保存轮换后的刷新 Cookie")


def send_telegram(message: str) -> bool:
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        log("WARN", "Telegram 配置不完整，跳过发送")
        print(f"--- 消息内容 ---\n{message}\n---------------")
        return False

    try:
        response = requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT_ID, "text": message},
            timeout=30,
        )
        response.raise_for_status()
        result = response.json()
        if result.get("ok") is not True:
            log("ERROR", "Telegram API 未确认消息发送")
            return False
        log("INFO", "Telegram 消息发送成功")
        return True
    except Exception as exc:
        # The request URL includes the bot token, so only log the exception type.
        log("ERROR", f"Telegram 发送失败: {type(exc).__name__}")
        return False


def get_waf_cookies() -> dict:
    log("INFO", f"访问 {SITE_URL}/sign-in 获取 WAF Cookie...")
    waf_cookies = {}

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=True,
            **({"proxy": {"server": PROXY_SERVER}} if PROXY_SERVER else {}),
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
            ],
        )
        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            user_agent=(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
            ),
        )
        try:
            page = context.new_page()
            page.goto(f"{SITE_URL}/sign-in", wait_until="domcontentloaded", timeout=30000)
            page.wait_for_timeout(3000)
            for cookie in context.cookies():
                name = cookie.get("name")
                value = cookie.get("value")
                if name in WAF_COOKIE_NAMES and value:
                    waf_cookies[name] = value
        except Exception as exc:
            log("WARN", f"获取 WAF Cookie 时页面访问失败: {type(exc).__name__}")
        finally:
            browser.close()

    if waf_cookies:
        log("INFO", f"获取到 {len(waf_cookies)} 个 WAF Cookie")
    else:
        log("WARN", "未获取到 WAF Cookie")
    return waf_cookies


def build_headers() -> dict:
    return {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": f"{SITE_URL}/profile",
        "Origin": SITE_URL,
        "Content-Type": "application/json",
        "Cache-Control": "no-cache, no-store",
    }


def refresh_auth(session: requests.Session, headers: dict) -> dict | None:
    """Exchange the site's refresh cookie for the current Bearer access token."""
    try:
        response = session.post(
            f"{SITE_URL}/api/user/auth/refresh",
            headers={name: value for name, value in headers.items() if name != "Authorization"},
            timeout=30,
        )
    except requests.RequestException as exc:
        log("ERROR", f"认证刷新请求失败: {type(exc).__name__}")
        return None

    if response.status_code == 200:
        save_refresh_cookie(session)

    try:
        payload = response.json()
    except ValueError:
        payload = {}

    bundle = payload.get("data") if isinstance(payload, dict) else None
    if (
        response.status_code != 200
        or not isinstance(payload, dict)
        or payload.get("success") is not True
        or not isinstance(bundle, dict)
    ):
        detail = response_message(payload) if isinstance(payload, dict) else "非 JSON 响应"
        log("ERROR", f"认证刷新失败: HTTP {response.status_code}; {detail}")
        if response.status_code == 401:
            code = response_code(payload) if isinstance(payload, dict) else ""
            if code == "AUTH_SESSION_REVOKED":
                log(
                    "ERROR",
                    "登录会话已被撤销或过期（常见原因：获取 Cookie 的浏览器会话仍在刷新触发重放保护）；"
                    "建议改用 ANYROUTER_ACCESS_TOKEN（个人访问令牌），或关闭旧会话后重新登录更新 NEW_API_REFRESH",
                )
            else:
                log(
                    "ERROR",
                    "刷新凭据已过期、被撤销或已轮换；建议改用 ANYROUTER_ACCESS_TOKEN（个人访问令牌），"
                    "或重新登录获取新凭据，不要重放旧 Cookie",
                )
        return None

    access_token = bundle.get("access_token")
    token_type = bundle.get("token_type")
    if not isinstance(access_token, str) or not access_token or token_type != "Bearer":
        log("ERROR", "认证刷新响应缺少有效的 Bearer 访问令牌")
        return None

    headers["Authorization"] = f"Bearer {access_token}"
    log("INFO", "认证刷新成功")
    return bundle


def api_request(
    session: requests.Session,
    method: str,
    path: str,
    headers: dict,
    *,
    params: dict | None = None,
    retry_auth: bool = True,
):
    response = session.request(
        method,
        f"{SITE_URL}{path}",
        headers=headers,
        params=params,
        timeout=30,
    )
    if response.status_code == 401 and retry_auth:
        bundle = refresh_auth(session, headers)
        if bundle:
            response = session.request(
                method,
                f"{SITE_URL}{path}",
                headers=headers,
                params=params,
                timeout=30,
            )
    return response


def get_user_info(session: requests.Session, headers: dict, *, retry_auth: bool = True) -> dict | None:
    try:
        response = api_request(session, "GET", "/api/user/self", headers, retry_auth=retry_auth)
    except requests.RequestException as exc:
        log("WARN", f"获取用户信息失败: {type(exc).__name__}")
        return None

    try:
        payload = response.json()
    except ValueError:
        payload = None

    if response.status_code == 403 and isinstance(payload, dict) and response_code(payload) == "ACCESS_TOKEN_SCOPE_DENIED":
        raise AccessTokenScopeDenied(response_message(payload))

    if response.status_code != 200 or not isinstance(payload, dict) or payload.get("success") is not True:
        detail = response_message(payload) if isinstance(payload, dict) else "非 JSON 响应"
        log("WARN", f"用户信息接口失败: HTTP {response.status_code}; {detail}")
        return None

    user = payload.get("data")
    if isinstance(user, dict) and isinstance(user.get("user"), dict):
        user = user["user"]
    if not isinstance(user, dict):
        log("WARN", "用户信息响应格式异常")
        return None

    return {
        "quota": user.get("quota"),
        "used_quota": user.get("used_quota"),
        "username": user.get("username", ""),
        "id": user.get("id", 0),
        "raw": user,
    }


def response_code(payload: dict) -> str:
    code = payload.get("code")
    return code.strip()[:64] if isinstance(code, str) and code.strip() else ""


def response_message(payload: dict) -> str:
    code = response_code(payload)
    message = ""
    for key in ("message", "msg", "error"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            message = value.strip()[:240]
            break
    if code and message and code != message:
        return f"{code}: {message}"
    return message or code or "未知错误"


def do_check_in(session: requests.Session, headers: dict, *, retry_auth: bool = True) -> bool:
    """Read current status, then use the site's current check-in endpoint once."""
    month = datetime.now(BEIJING).strftime("%Y-%m")
    try:
        status_response = api_request(
            session,
            "GET",
            "/api/user/checkin",
            headers,
            params={"month": month},
            retry_auth=retry_auth,
        )
    except requests.RequestException as exc:
        log("ERROR", f"读取签到状态失败: {type(exc).__name__}")
        return False

    try:
        status_payload = status_response.json()
    except ValueError:
        status_payload = None

    if (
        status_response.status_code != 200
        or not isinstance(status_payload, dict)
        or status_payload.get("success") is not True
        or not isinstance(status_payload.get("data"), dict)
    ):
        detail = response_message(status_payload) if isinstance(status_payload, dict) else "非 JSON 响应"
        if (
            status_response.status_code == 403
            and isinstance(status_payload, dict)
            and response_code(status_payload) == "ACCESS_TOKEN_SCOPE_DENIED"
        ):
            log("ERROR", f"访问令牌缺少读取签到状态权限（需要 wallet:read）: {detail}")
        else:
            log("ERROR", f"读取签到状态失败: HTTP {status_response.status_code}; {detail}")
        return False

    stats = status_payload["data"].get("stats")
    if not isinstance(stats, dict) or not isinstance(stats.get("checked_in_today"), bool):
        log("ERROR", "签到状态响应缺少 stats.checked_in_today")
        return False
    if stats["checked_in_today"]:
        log("INFO", "今日已签到")
        return True

    try:
        response = api_request(session, "POST", "/api/user/checkin", headers, retry_auth=retry_auth)
    except requests.RequestException as exc:
        log("ERROR", f"签到请求失败: {type(exc).__name__}")
        return False

    try:
        result = response.json()
    except ValueError:
        result = None

    if response.status_code == 200 and isinstance(result, dict):
        data = result.get("data")
        if result.get("success") is True and isinstance(data, dict):
            awarded = data.get("quota_awarded")
            log("INFO", f"签到成功，获得额度: {awarded if awarded is not None else '已记录'}")
            return True

    message = response_message(result) if isinstance(result, dict) else "响应格式异常"
    if response.status_code == 403 and isinstance(result, dict) and response_code(result) == "ACCESS_TOKEN_SCOPE_DENIED":
        log("ERROR", f"访问令牌缺少执行签到权限（需要 wallet:write）: {message}")
    elif "turnstile" in message.lower() or "captcha" in message.lower():
        log("ERROR", "本站要求 Turnstile 人机验证；脚本不会绕过验证，请在网站手动完成签到")
    else:
        log("ERROR", f"签到失败: HTTP {response.status_code}; {message}")
    return False


def format_balance(quota: int | None) -> str:
    if quota is None:
        return "N/A"
    balance = quota / QUOTA_PER_DOLLAR
    return f"{int(balance)}$" if balance == int(balance) else f"{balance:.2f}$"


def run_checkin():
    now = datetime.now(BEIJING)
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")

    log("INFO", "=" * 50)
    log("INFO", "AnyRouter 每日签到启动")
    log("INFO", f"北京时间: {now_str}")
    log("INFO", "=" * 50)

    use_access_token = bool(ANYROUTER_ACCESS_TOKEN)
    if not use_access_token and not NEW_API_REFRESH:
        log("ERROR", "缺少认证凭据，请设置 ANYROUTER_ACCESS_TOKEN（推荐）或 NEW_API_REFRESH Secret")
        sys.exit(1)

    access_token = ""
    refresh_cookie = ""
    if use_access_token:
        try:
            access_token = load_access_token()
        except Exception as exc:
            log("ERROR", f"访问令牌格式无效: {exc}")
            sys.exit(1)
    else:
        try:
            refresh_cookie = load_refresh_cookie()
        except Exception as exc:
            log("ERROR", f"读取认证状态失败: {type(exc).__name__}；请用新登录的 NEW_API_REFRESH 重新初始化")
            sys.exit(1)

    waf_cookies = get_waf_cookies()
    session = requests.Session()
    if PROXY_SERVER:
        session.trust_env = False
        session.proxies.update({"http": PROXY_SERVER, "https": PROXY_SERVER})

    headers = build_headers()
    if use_access_token:
        for name, value in waf_cookies.items():
            session.cookies.set(name, value, domain="anyrouter.top", path="/")
        headers["Authorization"] = f"Bearer {access_token}"
        log("INFO", "使用 ANYROUTER_ACCESS_TOKEN 进行认证（静态个人访问令牌）")
        log("INFO", f"已设置 {len(waf_cookies)} 个 WAF Cookie")
    else:
        cookies = dict(waf_cookies)
        cookies["new_api_has_session"] = "1"
        for name, value in cookies.items():
            session.cookies.set(name, value, domain="anyrouter.top", path="/")
        session.cookies.set("new_api_refresh", refresh_cookie, domain="anyrouter.top", path=REFRESH_COOKIE_PATH)
        log("INFO", f"已设置 {len(cookies) + 1} 个 Cookie")

        bundle = refresh_auth(session, headers)
        if not bundle:
            send_telegram(
                f"❌ AnyRouter 登录失败\n⏱️ 时间: {now_str}\n"
                "📝 原因: 认证 Cookie 被 AnyRouter 拒绝；建议改用 ANYROUTER_ACCESS_TOKEN，或重新登录更新 NEW_API_REFRESH"
            )
            sys.exit(1)

    profile_scope_denied = False
    try:
        user_info = get_user_info(session, headers, retry_auth=not use_access_token)
    except AccessTokenScopeDenied:
        profile_scope_denied = True
        user_info = None
        log("WARN", "访问令牌缺少 profile:read 权限，跳过余额查询，继续执行签到")

    if not user_info and not profile_scope_denied:
        log("ERROR", "访问当前用户信息失败")
        if use_access_token:
            send_telegram(
                f"❌ AnyRouter 登录验证失败\n⏱️ 时间: {now_str}\n"
                "📝 原因: 访问令牌无效或已过期；请检查 ANYROUTER_ACCESS_TOKEN"
            )
        else:
            send_telegram(f"❌ AnyRouter 登录验证失败\n⏱️ 时间: {now_str}")
        sys.exit(1)

    initial_balance = format_balance(user_info.get("quota")) if user_info else "N/A"
    if user_info:
        log("INFO", "登录验证成功")
        log("INFO", f"当前余额: {initial_balance}")

    checkin_success = do_check_in(session, headers, retry_auth=not use_access_token)
    if checkin_success and not profile_scope_denied:
        try:
            final_info = get_user_info(session, headers, retry_auth=not use_access_token)
        except AccessTokenScopeDenied:
            final_info = None
    else:
        final_info = None
    final_balance = format_balance(final_info.get("quota")) if final_info else "N/A"
    log("INFO", f"签到后余额: {final_balance}")

    message = (
        "🎁 AnyRouter 签到通知\n\n"
        f"📋 签到结果: {'成功或今日已签到' if checkin_success else '失败'}\n"
        f"💰 签到前余额: {initial_balance}\n"
        f"💰 当前余额: {final_balance}\n"
        f"⏱️ 时间: {now_str}"
    )
    send_telegram(message)
    log("INFO", "=== 脚本执行完毕 ===")

    if not checkin_success:
        sys.exit(1)


def main():
    try:
        run_checkin()
    except KeyboardInterrupt:
        log("WARN", "用户中断")
        sys.exit(130)
    except Exception as exc:
        error = type(exc).__name__
        log("ERROR", f"脚本执行出错: {error}")
        send_telegram(
            f"❌ AnyRouter 脚本异常\n"
            f"⏱️ 时间: {datetime.now(BEIJING).strftime('%Y-%m-%d %H:%M:%S')}\n📝 错误: {error}"
        )
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare-state", action="store_true")
    options = parser.parse_args()
    if options.prepare_state:
        prepare_auth_state()
    else:
        main()
