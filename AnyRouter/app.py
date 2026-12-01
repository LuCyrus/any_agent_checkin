#!/usr/bin/env python3

import os
import sys
import requests
from datetime import datetime
from zoneinfo import ZoneInfo
from playwright.sync_api import sync_playwright

# The frontend refresh endpoint exchanges this cookie for a short-lived token.
# SESSION is retained only for installations that still use the legacy cookie.
NEW_API_REFRESH = os.getenv("NEW_API_REFRESH") or ""
SESSION = os.getenv("SESSION") or ""
USER_ID = os.getenv("USER_ID") or ""  # Optional legacy user id.
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN") or ""
TG_CHAT_ID = os.getenv("TG_CHAT_ID") or ""
PROXY_SERVER = (os.getenv("PROXY_SERVER") or "").strip()

SITE_URL = "https://anyrouter.top"
QUOTA_PER_DOLLAR = 500000
WAF_COOKIE_NAMES = ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]
BEIJING = ZoneInfo("Asia/Shanghai")


def log(level: str, msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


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
    }


def refresh_auth(session: requests.Session, headers: dict) -> dict | None:
    """Exchange the site's refresh cookie for the current Bearer access token."""
    try:
        response = session.post(
            f"{SITE_URL}/api/user/auth/refresh",
            headers=headers,
            timeout=30,
        )
    except requests.RequestException as exc:
        log("ERROR", f"认证刷新请求失败: {type(exc).__name__}")
        return None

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


def get_user_info(session: requests.Session, headers: dict) -> dict | None:
    try:
        response = api_request(session, "GET", "/api/user/self", headers)
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        log("WARN", f"获取用户信息失败: {type(exc).__name__}")
        return None

    if response.status_code != 200 or not isinstance(payload, dict) or payload.get("success") is not True:
        log("WARN", f"用户信息接口失败: HTTP {response.status_code}")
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


def response_message(payload: dict) -> str:
    for key in ("message", "msg", "error", "code"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value[:240]
    return "未知错误"


def do_check_in(session: requests.Session, headers: dict) -> bool:
    """Read current status, then use the site's current check-in endpoint once."""
    month = datetime.now(BEIJING).strftime("%Y-%m")
    try:
        status_response = api_request(
            session,
            "GET",
            "/api/user/checkin",
            headers,
            params={"month": month},
        )
        status_payload = status_response.json()
    except (requests.RequestException, ValueError) as exc:
        log("ERROR", f"读取签到状态失败: {type(exc).__name__}")
        return False

    if (
        status_response.status_code != 200
        or not isinstance(status_payload, dict)
        or status_payload.get("success") is not True
        or not isinstance(status_payload.get("data"), dict)
    ):
        log("ERROR", f"读取签到状态失败: HTTP {status_response.status_code}")
        return False

    stats = status_payload["data"].get("stats")
    if not isinstance(stats, dict) or not isinstance(stats.get("checked_in_today"), bool):
        log("ERROR", "签到状态响应缺少 stats.checked_in_today")
        return False
    if stats["checked_in_today"]:
        log("INFO", "今日已签到")
        return True

    try:
        response = api_request(session, "POST", "/api/user/checkin", headers)
        result = response.json()
    except (requests.RequestException, ValueError) as exc:
        log("ERROR", f"签到请求失败: {type(exc).__name__}")
        return False

    if response.status_code == 200 and isinstance(result, dict):
        data = result.get("data")
        if result.get("success") is True and isinstance(data, dict):
            awarded = data.get("quota_awarded")
            log("INFO", f"签到成功，获得额度: {awarded if awarded is not None else '已记录'}")
            return True

    message = response_message(result) if isinstance(result, dict) else "响应格式异常"
    if "turnstile" in message.lower() or "captcha" in message.lower():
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

    if not NEW_API_REFRESH and not SESSION:
        log("ERROR", "缺少认证 Cookie，请设置 NEW_API_REFRESH Secret")
        sys.exit(1)

    waf_cookies = get_waf_cookies()
    session = requests.Session()
    if PROXY_SERVER:
        session.trust_env = False
        session.proxies.update({"http": PROXY_SERVER, "https": PROXY_SERVER})

    cookies = dict(waf_cookies)
    # The refresh endpoint expects new_api_refresh. Keep SESSION as a legacy
    # fallback only; a browser session cookie is not interchangeable with it.
    if NEW_API_REFRESH:
        cookies["new_api_refresh"] = NEW_API_REFRESH
        cookies["new_api_has_session"] = "1"
        log("INFO", "使用 NEW_API_REFRESH Cookie 刷新认证")
    elif SESSION:
        cookies["session"] = SESSION
        cookies["new_api_has_session"] = "1"
        log("INFO", "使用 SESSION Cookie 兼容认证")
    if not NEW_API_REFRESH and USER_ID:
        cookies["user_id"] = USER_ID
    for name, value in cookies.items():
        session.cookies.set(name, value, domain="anyrouter.top", path="/")
    log("INFO", f"已设置 {len(cookies)} 个 Cookie")

    headers = build_headers()
    bundle = refresh_auth(session, headers)
    if not bundle:
        send_telegram(
            f"❌ AnyRouter 登录失败\n⏱️ 时间: {now_str}\n"
            "📝 原因: 认证 Cookie 被 AnyRouter 拒绝；请确认 NEW_API_REFRESH 是当前 new_api_refresh Cookie 值"
        )
        sys.exit(1)

    user_info = get_user_info(session, headers)
    if not user_info:
        log("ERROR", "访问当前用户信息失败")
        send_telegram(f"❌ AnyRouter 登录验证失败\n⏱️ 时间: {now_str}")
        sys.exit(1)

    initial_balance = format_balance(user_info.get("quota"))
    log("INFO", "登录验证成功")
    log("INFO", f"当前余额: {initial_balance}")

    checkin_success = do_check_in(session, headers)
    final_info = get_user_info(session, headers) if checkin_success else None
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
            f"❌ AnyRouter 脚本异常\n👤 账户: {USER_ID or '未配置'}\n"
            f"⏱️ 时间: {datetime.now(BEIJING).strftime('%Y-%m-%d %H:%M:%S')}\n📝 错误: {error}"
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
