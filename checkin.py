# -*- coding: utf-8 -*-
"""
SIS 论坛自动打卡 (多账号 + 三签 + 管理打卡 + WxPusher 结果推送)
v2: 增加论坛防护(盾)识别与自动过盾
    - 识别 JS 质询中间页 (无 formhash + 小体积 + 盾特征)
    - 从盾页 JS 提取 cookie 写入会话后重放请求
    - 请求内重试 + 登录页长间隔重试, 应对临时开盾
"""
import os
import re
import sys
import time
import random
import logging
import traceback
from html import unescape
from urllib.parse import urljoin
from email.utils import parsedate_to_datetime

import requests
import pyotp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BJ_OFFSET = 8 * 3600  # 北京时间 = UTC+8
IS_LOCAL = os.environ.get("GITHUB_ACTIONS", "").lower() != "true"


def load_env_file():
    p = os.path.join(BASE_DIR, ".env")
    if not os.path.exists(p):
        return
    raw = open(p, "rb").read()
    text = None
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = raw.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if k and k not in os.environ:
            os.environ[k] = v


load_env_file()

# ─────────────── 全局配置 ───────────────
PROXY = os.environ.get("SIS_PROXY", "").strip()
DEBUG = os.environ.get("DEBUG", "0") == "1"
AT_MIDNIGHT = os.environ.get("SIS_AT_MIDNIGHT", "0").strip().lower() in ("1", "true", "yes", "on")
WXPUSHER_SPT = os.environ.get("WXPUSHER_SPT", "").strip()
RUN_LABEL = os.environ.get("RUN_LABEL", "").strip()

DOMAINS = ["https://sexinsex.net/bbs"]
TIMEOUT = 30
RETRIES = 3
ACCOUNT_GAP = (8, 15)

# ─────────────── 盾/防护相关配置 ───────────────
SHIELD_RETRIES = 4      # 单次请求内: 盾页最多重试次数
SHIELD_WAIT = (3, 6)    # 盾页重试基础间隔(秒), 每次叠加递增
TINY_PAGE = 4096        # 响应小于该字节数且无 formhash -> 疑似盾页
LOGIN_SHIELD_ROUNDS = 3 # 登录页外层重试轮数
LOGIN_SHIELD_WAIT = 30  # 登录页外层重试基础等待(秒), 每轮叠加

# 盾页常见特征(JS 质询/刷新跳转/WAF 提示)
SHIELD_MARKS = (
    "location.reload",
    "window.location.reload",
    "location.href=",
    "document.cookie",
    "document.location",
    "attackevasive",
    "http-equiv=\"refresh\"",
    "请启用javascript",
    "浏览器不支持javascript",
    "防火墙",
    "安全验证",
    "正在验证",
    "请稍候",
    "访问验证",
    "checking your browser",
    "ddos",
)

QUESTION_NAMES = {
    0: "无安全提问",
    1: "母亲的名字",
    2: "爷爷的名字",
    3: "父亲出生的城市",
    4: "您其中一位老师的名字",
    5: "您个人计算机的型号",
    6: "您最喜欢的餐馆名称",
    7: "驾驶执照的最后四位数字",
}
QUESTION_KEYWORDS = [
    ("母亲", 1), ("爷爷", 2), ("父亲", 3), ("出生", 3),
    ("老师", 4), ("计算机", 5), ("电脑", 5),
    ("餐馆", 6), ("餐厅", 6),
    ("驾照", 7), ("驾驶", 7), ("执照", 7),
]


def parse_question(raw):
    if not raw:
        return ""
    v = raw.strip()
    if v.isdigit():
        return v
    for kw, num in QUESTION_KEYWORDS:
        if kw in v:
            return str(num)
    return v


def mask(s):
    if not s:
        return "(空)"
    return s[0] + "*" * max(len(s) - 1, 1)


def load_accounts():
    accounts = []
    i = 1
    while True:
        user = os.environ.get(f"SIS_USER_{i}", "").strip()
        if not user:
            break
        accounts.append({
            "idx": i,
            "user": user,
            "pass": os.environ.get(f"SIS_PASS_{i}", "").strip(),
            "question": os.environ.get(f"SIS_QUESTION_{i}", "").strip(),
            "answer": os.environ.get(f"SIS_ANSWER_{i}", "").strip(),
            "totp": os.environ.get(f"SIS_TOTP_{i}", "").replace(" ", "").replace("-", "").upper(),
        })
        i += 1
    legacy = os.environ.get("SIS_USER", "").strip()
    if legacy and all(a["user"] != legacy for a in accounts):
        accounts.append({
            "idx": len(accounts) + 1,
            "user": legacy,
            "pass": os.environ.get("SIS_PASS", "").strip(),
            "question": os.environ.get("SIS_QUESTION", "").strip(),
            "answer": os.environ.get("SIS_ANSWER", "").strip(),
            "totp": os.environ.get("SIS_TOTP", "").replace(" ", "").replace("-", "").upper(),
        })
    return accounts


logger = logging.getLogger("sis")
logger.setLevel(logging.DEBUG)
_fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")


def _bj_time(secs=None):
    """日志时间戳按北京时间显示(GitHub Actions 默认 UTC)"""
    return time.gmtime((secs if secs is not None else time.time()) + BJ_OFFSET)


_fmt.converter = _bj_time
_sh = logging.StreamHandler(sys.stdout)
_sh.setFormatter(_fmt)
logger.addHandler(_sh)
if IS_LOCAL:
    _fh = logging.FileHandler(os.path.join(BASE_DIR, "sis_checkin.log"), encoding="utf-8")
    _fh.setFormatter(_fmt)
    logger.addHandler(_fh)


def log(msg):
    logger.info(str(msg))


UA_LIST = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
]

FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.S | re.I)


def attr(tag, name):
    m = re.search(r'(?<![\w-])' + name + r'\s*=\s*["\']([^"\']*)["\']', tag, re.I)
    return unescape(m.group(1)) if m else ""


def gbk_text(content):
    return content.decode("gbk", errors="replace")


def extract_message(text):
    pats = [
        r'<ins[^>]*class="logininfo"[^>]*>(.*?)</ins>',
        r'<div[^>]*class="[^"]*message[^"]*"[^>]*>(.*?)</div>',
        r'<div[^>]*id="messagetext"[^>]*>(.*?)</div>',
    ]
    for p in pats:
        m = re.search(p, text, re.S | re.I)
        if m:
            seg = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1))).strip()
            if seg:
                return seg[:200]
    return ""


def find_formhash(text):
    m = (re.search(r'name=["\']formhash["\'][^>]*value=["\']([a-f0-9]{6,10})["\']', text, re.I)
         or re.search(r'formhash=([a-f0-9]{6,10})', text, re.I))
    return m.group(1) if m else ""


def parse_form(form_html):
    head = form_html.split(">", 1)[0] + ">"
    fields, submits = {}, {}
    for tag in re.findall(r"<input\b[^>]*>", form_html, re.I):
        t = (attr(tag, "type") or "text").lower()
        name = attr(tag, "name")
        if not name:
            continue
        if t in ("submit", "button", "image"):
            submits.setdefault(name, attr(tag, "value"))
            continue
        if t in ("file", "reset"):
            continue
        if t in ("checkbox", "radio") and "checked" not in tag.lower():
            continue
        fields.setdefault(name, attr(tag, "value"))
    for tag in re.findall(r"<button\b[^>]*>", form_html, re.I):
        name = attr(tag, "name")
        if name:
            submits.setdefault(name, attr(tag, "value"))
    return {
        "action": attr(head, "action"),
        "method": (attr(head, "method") or "get").upper(),
        "fields": fields,
        "submits": submits,
    }


def describe_form(form_html):
    head = form_html.split(">", 1)[0] + ">"
    lines = [f"action={attr(head, 'action') or '(空)'} method={attr(head, 'method') or 'get'}"]
    for tag in re.findall(r"<(?:input|button)\b[^>]*>", form_html, re.I):
        n = attr(tag, "name")
        t = (attr(tag, "type") or ("submit" if tag.lower().startswith("<button") else "text")).lower()
        v = attr(tag, "value")
        lines.append(f"  [{t}] {n or '(无name)'} = {v[:20] if v else '(空)'}")
    return "\n".join(lines)


# ─────────────── 打卡格子状态解析 ───────────────
def parse_slots(page):
    """解析 mycheckin 页面的格子 -> {seq: (class, 状态文字)}"""
    slots = {}
    for chunk in re.split(r'(?=<div\s+class="ck-slot[\s"])', page)[1:]:
        m = re.search(r'class="([^"]*)"[^>]*data-seq=["\'](\d+)["\']', chunk)
        if not m:
            continue
        cls, seq = m.group(1), m.group(2)
        ms = re.search(r'ck-slot-status">(.*?)</div>', chunk, re.S)
        status = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", ms.group(1))).strip() if ms else ""
        slots[seq] = (cls, status)
    return slots


def compact_status(status):
    """格子状态压短: '已打 13:56' -> '13:56✓'"""
    if not status:
        return ""
    s = status.strip()
    if s.startswith("已打"):
        return s[2:].strip() + "✓"
    if "待打卡" in s:
        return "待打"
    if "未解锁" in s:
        return "未解锁"
    if "剩余时间不足" in s:
        return "时间不足"
    return s[:12]


def slots_str(slots):
    """格子状态拼成一行: '1次00:03✓ 2次待打 3次未解锁'"""
    parts = []
    for seq in sorted(slots, key=lambda x: int(x) if x.isdigit() else 99):
        cls, status = slots[seq]
        c = compact_status(status) or ("已打✓" if "ck-slot-done" in cls else "?")
        parts.append(f"{seq}次{c}")
    return " ".join(parts)


# ─────────────── 首签 ───────────────
def bj_seconds(offset=0.0):
    t = time.gmtime(time.time() + offset + BJ_OFFSET)
    return t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec


def wait_for_midnight(server_offset=0.0):
    bj_now = bj_seconds(server_offset)
    # 首签预登录任务的计划触发时刻是当天 23:30：
    # 若任务仍在 23 点执行，则等待即将到来的 0 点；
    # 若已跨过 0 点才被 GitHub 延迟启动，则立即尝试当天首签，
    # 不要错误地再等待将近 24 小时。
    if bj_now < 23 * 60 * 60:
        log(f"首签任务延迟启动；当前北京时间已过 0 点 {bj_now // 60} 分钟，直接尝试打卡")
        return
    wait = 86400 - bj_now + 2 + random.uniform(0, 2)
    log(f"首签: 距北京时间 0 点还有 {int(wait // 3600)} 小时 {int(wait % 3600 // 60)} 分, "
        f"将在 0 点过 2~4 秒提交第 1 次卡, 开始等待 ...")
    end = time.time() + wait
    while True:
        remain = end - time.time()
        if remain <= 0:
            break
        time.sleep(min(remain, 1800))
    log("已到北京时间 0 点, 开始打卡")


# ─────────────── WxPusher 推送 ───────────────
def push_notify(title, content):
    if not WXPUSHER_SPT:
        log("未配置 WXPUSHER_SPT, 跳过推送(不影响打卡)")
        return
    payload = {"spt": WXPUSHER_SPT, "summary": title[:100], "content": content[:480]}
    for attempt in (1, 2):
        try:
            r = requests.post("https://wxpusher.zjiecode.com/api/send/message/simple-push",
                              json=payload, timeout=15)
            log(f"推送: HTTP {r.status_code} {r.text[:150]}")
            if r.status_code == 200 and '"code":1000' in r.text:
                log("推送成功 ✓")
                return
        except Exception as e:
            log(f"推送异常: {e}")
        if attempt == 1:
            time.sleep(5)
    log("推送失败(不影响打卡结果, 打卡明细见上方日志)")


def build_report(results, mode):
    """results: [{user, login, punch, staff}] -> (标题, 正文)"""
    now = time.strftime("%m-%d %H:%M", time.gmtime(time.time() + BJ_OFFSET))
    ok_count = 0
    lines = [f"SIS打卡 {now} ({mode})"]
    for r in results:
        ok = (r["login"] == "成功" and r["punch"] != "未执行"
              and not r["punch"].startswith("失败"))
        ok_count += ok
        icon = "✅" if ok else "❌"
        login = r["login"][:50]
        lines.append(f"{icon}{r['user']} 登录:{login} 打卡:{r['punch']} 管理:{r['staff']}")
    lines.append(f"合计 {ok_count}/{len(results)} 成功")
    title = (f"SIS打卡成功{ok_count}/{len(results)}"
             if ok_count == len(results) else f"SIS打卡异常{ok_count}/{len(results)}")
    return title, "\n".join(lines)


# ─────────────── 客户端 ───────────────
class Client:
    def __init__(self, base, acct):
        self.base = base.rstrip("/")
        self.idx = acct["idx"]
        self.user = acct["user"]
        self.password = acct["pass"]
        self.question_raw = acct["question"]
        self.answer = acct["answer"]
        self.totp_secret = acct["totp"]
        self.server_offset = 0.0
        self._offset_logged = False
        self.s = requests.Session()
        self.s.headers.update({
            "User-Agent": random.choice(UA_LIST),
            "Referer": self.base + "/index.php",
            "Accept-Language": "zh-CN,zh;q=0.9",
        })
        if PROXY:
            self.s.proxies = {"http": PROXY, "https": PROXY}
            log(f"[{self.user}] 已启用代理: {PROXY}")

    def _url(self, path):
        return path if path.startswith("http") else urljoin(self.base + "/", path.lstrip("/"))

    def _domain(self):
        host = re.sub(r"^https?://", "", self.base).split("/")[0]
        return "." + host.split(".", 1)[-1] if host.count(".") >= 2 else "." + host

    def _enc(self, data):
        out = {}
        for k, v in data.items():
            if isinstance(v, str) and any(ord(c) > 127 for c in v):
                try:
                    v = v.encode("gbk")
                except Exception:
                    pass
            out[k] = v
        return out

    # ── 盾识别与处理 ──
    def _is_shield(self, text, nbytes):
        """判断响应是否为论坛防护(盾)的中间页:
        无 formhash + (盾特征 或 极小体积)。正常提示页/2FA页显式排除。"""
        tl = (text or "").lower()
        if not tl:
            return nbytes < TINY_PAGE
        # Discuz 正常提示页(登录成功/错误提示等), 不当作盾
        if "messagetext" in tl or "messageinfo" in tl:
            return False
        # 2FA 页含 formhash, 但双保险排除
        if "twofa" in tl:
            return False
        if find_formhash(text):
            return False
        marks = sum(1 for m in SHIELD_MARKS if m in tl)
        if marks >= 1 and nbytes < 30000:
            return True
        if nbytes < TINY_PAGE:
            return True
        return False

    def _apply_js_cookies(self, text):
        """从盾页 JS 中提取 document.cookie 并写入会话, 返回提取结果列表"""
        added = []
        dom = self._domain()
        # 1) 字面量: document.cookie = "name=value; path=/; expires=..."
        for m in re.finditer(r'document\.cookie\s*=\s*(["\'])\s*([^"\']+?)\s*\1', text, re.I):
            first = m.group(2).split(";")[0].strip()
            if "=" not in first:
                continue
            name, _, val = first.partition("=")
            name, val = name.strip(), val.strip()
            if name and re.match(r'^[A-Za-z0-9_\-\[\]]+$', name):
                self.s.cookies.set(name, val, domain=dom, path="/")
                added.append(f"{name}={val[:24]}")
        # 2) 拼接变量: document.cookie = "name=" + a  (且页面里有 var a = 123)
        for m in re.finditer(
                r'document\.cookie\s*=\s*(["\'])\s*([A-Za-z0-9_\-\[\]]+)\s*=\s*\1\s*\+\s*([A-Za-z_]\w*)',
                text, re.I):
            var, name = m.group(3), m.group(2)
            vm = re.search(r'(?:var\s+|;\s*|\b)' + re.escape(var) + r'\s*=\s*["\']?([A-Za-z0-9_\-\.]+)',
                           text)
            if vm:
                self.s.cookies.set(name, vm.group(1), domain=dom, path="/")
                added.append(f"{name}={vm.group(1)[:24]}")
        return added

    def _request(self, method, path, data=None, extra_headers=None):
        url = self._url(path)
        last = None
        net_attempt = 0    # 网络类异常重试
        shield_count = 0   # 盾页重试
        while True:
            if shield_count >= SHIELD_RETRIES:
                raise RuntimeError(
                    f"疑似被论坛防护拦截, 重试 {shield_count} 次仍返回盾页面: {url} "
                    f"(可尝试配置代理 SIS_PROXY 或稍后重试)")
            if net_attempt >= RETRIES:
                raise last

            try:
                if net_attempt > 0:
                    wait = 5 * (net_attempt + 1)
                    log(f"等待 {wait} 秒, 第 {net_attempt + 1}/{RETRIES} 次尝试 ...")
                    time.sleep(wait)
                else:
                    time.sleep(random.uniform(2, 5))
                log(f">> [{self.user}] {method} {url}")
                if method == "GET":
                    r = self.s.get(url, timeout=TIMEOUT, headers=extra_headers or {})
                else:
                    r = self.s.post(url, data=self._enc(data or {}), timeout=TIMEOUT,
                                    headers=extra_headers or {})
                log(f"<< HTTP {r.status_code} ({len(r.content)} 字节)")
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                net_attempt += 1
                last = e
                logger.warning(f"网络异常(第 {net_attempt} 次): {type(e).__name__}: {e}")
                continue

            d = r.headers.get("Date")
            if d and not self._offset_logged:
                try:
                    self.server_offset = parsedate_to_datetime(d).timestamp() - time.time()
                    self._offset_logged = True
                    log(f"服务器时间与本地偏差: {self.server_offset:+.1f} 秒")
                except Exception:
                    pass

            text = gbk_text(r.content)

            if r.status_code in (403, 503):
                snippet = text[:200].replace("\n", " ")
                raise RuntimeError(f"HTTP {r.status_code} 可能被盾拦截: {url} | 页面片段: {snippet}")

            # 盾处理: 提取 JS cookie -> 等待 -> 重放同一请求
            if self._is_shield(text, len(r.content)):
                shield_count += 1
                cookies_added = self._apply_js_cookies(text)
                log(f"⚠ [{self.user}] 疑似被论坛防护拦截 "
                    f"(HTTP {r.status_code}, {len(r.content)} 字节, 无 formhash), "
                    f"第 {shield_count}/{SHIELD_RETRIES} 次过盾尝试")
                log(f"   页面片段: {text[:300]}".replace("\n", " "))
                if cookies_added:
                    log(f"   已从页面JS提取 cookie 并写入会话: {', '.join(cookies_added)}")
                else:
                    log("   页面中未找到可提取的 cookie, 仅等待后重试")
                self.dump("shield_page", r.content)
                time.sleep(random.uniform(*SHIELD_WAIT) + shield_count * 3)
                continue

            return r, text

    def get(self, path, **kw):
        return self._request("GET", path, extra_headers=kw.get("headers"))

    def post(self, path, data, **kw):
        return self._request("POST", path, data=data, extra_headers=kw.get("headers"))

    def dump(self, name, content):
        """html 调试文件: 仅本地 + DEBUG=1 时生成"""
        if not IS_LOCAL or not DEBUG:
            return
        fn = f"{name}_{self.idx}.html"
        with open(os.path.join(BASE_DIR, fn), "wb") as f:
            f.write(content)
        log(f"调试文件已保存: {fn}")

    def has_auth_cookie(self):
        return any("auth" in c.name.lower() for c in self.s.cookies)

    def needs_2fa(self, text):
        tl = text.lower()
        if "twofa" in tl or "totp" in tl:
            return True
        for k in ("两步验证", "二步验证", "动态码", "动态密码", "验证并登录", "谷歌验证", "身份验证", "验证器"):
            if k in text:
                return True
        return False

    def _totp_now(self, totp):
        now = time.time() + self.server_offset
        remain = totp.interval - (now % totp.interval)
        if remain < 3:
            time.sleep(remain + 1)
            now = time.time() + self.server_offset
        return totp.at(now)

    @staticmethod
    def _find_code_field(fields):
        for n in fields:
            ln = n.lower()
            if ln in ("formhash", "referer"):
                continue
            if "token" in ln or "hash" in ln:
                continue
            if any(k in ln for k in ("code", "otp", "totp", "verify", "2fa", "twofa")):
                return n
        return None

    # ─────────────── 登录 ───────────────
    def _credential_phase(self):
        # 登录页是盾最容易命中的入口, 外层再做长间隔重试
        fh = ""
        for round_no in range(1, LOGIN_SHIELD_ROUNDS + 1):
            r, text = self.get("logging.php?action=login")
            fh = find_formhash(text)
            if fh:
                break
            if not self._is_shield(text, len(r.content)):
                raise RuntimeError("登录页未找到 formhash")
            wait = LOGIN_SHIELD_WAIT * round_no
            log(f"[{self.user}] 登录页仍被防护拦截 (第 {round_no}/{LOGIN_SHIELD_ROUNDS} 轮), "
                f"等待 {wait} 秒后再试 ...")
            time.sleep(wait)
        else:
            raise RuntimeError(
                "登录页连续被论坛防护拦截, 本轮放弃 "
                "(防护多为临时开启, 下个定时任务会自动重试; 也可配置代理 SIS_PROXY 换出口IP)")

        qid = parse_question(self.question_raw)
        log(f"提交登录: [{self.user}] 密码长度[{len(self.password)}] "
            f"提问[{qid or '未配置'}] 答案[{mask(self.answer)}]")
        data = {
            "formhash": fh,
            "referer": "index.php",
            "loginfield": "username",
            "username": self.user,
            "password": self.password,
            "questionid": qid or "0",
            "answer": self.answer,
            "cookietime": "2592000",
            "loginsubmit": "true",
        }
        r, text = self.post("logging.php?action=login&loginsubmit=yes", data,
                            headers={"Referer": self.base + "/logging.php?action=login"})
        self.dump("login_response", r.content)
        msg = extract_message(text)
        if msg:
            log(f"论坛提示: {msg}")
        return r, text, fh

    def login(self):
        for cycle in (1, 2):
            log(f"---- [{self.user}] 登录周期 {cycle}/2 ----")
            r, text, fh = self._credential_phase()
            if self.needs_2fa(text):
                if not self.totp_secret:
                    raise RuntimeError(
                        f"论坛要求两步验证, 但未配置 SIS_TOTP_{self.idx}")
                if self.submit_2fa(text, cycle):
                    log(f"[{self.user}] 登录成功: 已获得 auth cookie ✓")
                    return
                if cycle == 1:
                    log("本轮两步验证未通过, 重新完整登录(获取新令牌)再试 ...")
                    continue
            else:
                if self.has_auth_cookie():
                    log(f"[{self.user}] 登录成功: 已获得 auth cookie ✓")
                    return
            msg = extract_message(text)
            hint = ""
            if msg:
                if "密码" in msg and "通过" not in msg:
                    hint = f"(检查 SIS_PASS_{self.idx})"
                elif any(k in msg for k in ("提问", "回答", "安全")):
                    hint = (f"(检查 SIS_QUESTION_{self.idx}/SIS_ANSWER_{self.idx}, "
                            "没绑定提问就置空)")
                elif any(k in msg for k in ("尝试", "锁定")):
                    hint = "(错误次数过多被临时锁定)"
            raise RuntimeError("登录被拒绝: " + (msg or "(论坛未返回具体原因)") + hint)
        raise RuntimeError("两步验证多次未通过(验证码错误): 核对 SIS_TOTP 与验证器 App 是否一致, "
                           "或等 30-60 分钟后再试")

    def submit_2fa(self, html, cycle):
        totp = pyotp.TOTP(self.totp_secret)
        referer = {"Referer": self.base + "/logging.php?action=login&loginsubmit=yes"}
        text = html
        for attempt in (1, 2):
            forms = FORM_RE.findall(text)
            fhtml = (next((f for f in forms if "twofa_code" in f.lower()), None)
                     or next((f for f in forms if "twofa" in f.lower()), None))
            if not fhtml:
                raise RuntimeError("响应里没有两步验证表单")
            target = parse_form(fhtml)
            code_field = self._find_code_field(target["fields"])
            if not code_field:
                raise RuntimeError("未找到验证码输入框")
            data = dict(target["fields"])
            data.update(target["submits"])
            code = self._totp_now(totp)
            data[code_field] = code
            action = target["action"] or "logging.php?action=twofa"
            log(f"[{self.user}] 提交验证码[{code}] -> {action}")
            r, text = self.post(action, data, headers=referer)
            self.dump(f"twofa_response_c{cycle}_{attempt}", r.content)
            msg = extract_message(text)
            if msg:
                log(f"论坛提示: {msg}")
            if self.has_auth_cookie():
                log("两步验证通过 ✓")
                return True
            if attempt == 1:
                log("验证码未通过, 等待下一个 30 秒窗口换新码 ...")
                remain = totp.interval - (time.time() % totp.interval)
                time.sleep(remain + 1.5)
        return False

    # ─────────────── 普通打卡 ───────────────
    def punch(self):
        attempts = 0
        while True:
            r, page = self.get("mycheckin.php")
            self.dump("mycheckin_page", r.content)
            if 'id="ck_login_btn"' in page:
                raise RuntimeError("打卡页是游客版 — 登录态未生效")
            slots_info = parse_slots(page)
            log(f"[{self.user}] 今日格子: {slots_str(slots_info)}")
            slots = re.findall(r'<div\s+class="([^"]*)"[^>]*data-seq=["\'](\d+)["\']', page)
            done_cnt = sum(1 for cls, _ in slots if "ck-slot-done" in cls)
            if done_cnt >= 3:
                log(f"[{self.user}] 今日 3 次打卡已全部完成")
                return f"3次已完成(跳过)[{slots_str(slots_info)}]"
            mform = re.search(r'<form[^>]*id=["\']ck_punch_form["\'][^>]*>(.*?)</form>',
                              page, re.S | re.I)
            if not mform:
                raise RuntimeError("登录态正常但未找到打卡表单")
            form = parse_form(mform.group(0))
            action = form["action"] or "mycheckin.php?action=punch"
            fh = form["fields"].get("formhash") or find_formhash(page)
            if not fh:
                raise RuntimeError("打卡表单里没有 formhash")
            seq = "?"
            can_submit = True
            state = ""
            mbtn = re.search(r'<button[^>]*id=["\']ck_btn_punch["\'][^>]*>', page, re.I)
            if mbtn:
                btag = mbtn.group(0)
                state = (re.search(r'data-next-state=["\']([^"\']*)["\']', btag) or [None, ""])[1]
                seq = (re.search(r'data-next-seq=["\'](\d+)["\']', btag) or [None, "?"])[1]
                disabled = bool(re.search(r'\bdisabled\b', btag, re.I))
                log(f"[{self.user}] 按钮: state={state} seq={seq} disabled={disabled}")
                if disabled or (state and state != "ok"):
                    can_submit = False
            else:
                seq = next((s for cls, s in slots if "ck-slot-next" in cls), "1")
            if not can_submit:
                mrem = re.search(r'data-remain=["\'](\d+)["\']', page)
                if mrem:
                    mins = int(mrem.group(1)) // 60
                    log(f"[{self.user}] 间隔未到: 第 {seq} 次还需约 {mins} 分钟, 本次跳过")
                    return f"第{seq}次间隔未到({mins}分钟, 跳过)[{slots_str(slots_info)}]"
                log(f"[{self.user}] 当前不可打卡: state={state} (今日剩余时间不足)")
                return f"今日剩余时间不足(跳过)[{slots_str(slots_info)}]"
            data = dict(form["fields"])
            data.update(form["submits"])
            data["formhash"] = fh
            log(f"[{self.user}] 提交第 {seq} 次打卡 -> POST {action}")
            r, resp = self.post(action, data, headers={"Referer": self.base + "/mycheckin.php"})
            self.dump("last_punch_response", r.content)
            msg = extract_message(resp)
            if msg:
                log(f"打卡返回: {msg}")
            r, page2 = self.get("mycheckin.php")
            target_cls = ""
            for cls, s in re.findall(r'<div\s+class="([^"]*)"[^>]*data-seq=["\'](\d+)["\']', page2):
                if s == str(seq):
                    target_cls = cls
                    break
            if "ck-slot-done" in target_cls:
                log(f"✅ [{self.user}] 第 {seq} 次打卡成功")
                return f"第{seq}次打卡成功[{slots_str(parse_slots(page2))}]"
            attempts += 1
            if attempts >= 3:
                raise RuntimeError(f"提交后第 {seq} 格仍非已打状态(已试{attempts}次)")
            log(f"提交后未见生效, 第 {attempts}/3 次重试 ...")
            time.sleep(15)

    # ─────────────── 管理打卡 ───────────────
    def staff_punch(self):
        r, page = self.get("staffcheckin.php")
        self.dump("staff_page", r.content)
        if "权限不足" in page or "仅论坛管理人员" in page:
            log(f"[{self.user}] 管理打卡: 无权限(非管理人员), 跳过")
            return "无权限(跳过)"
        if 'id="ck_login_btn"' in page:
            raise RuntimeError("管理打卡页是游客版 — 登录态未生效")
        parts = re.split(r'(?=<div[^>]*id="st_area_card_\d+")', page)
        cards = [p for p in parts if 'id="st_area_card_' in p]
        if not cards:
            log(f"[{self.user}] 管理打卡: 页面无可签大区, 跳过")
            return "无在职大区(跳过)"
        log(f"[{self.user}] 管理打卡: 共 {len(cards)} 个在职大区")
        signed, alldone, abnormal = [], [], []
        for card in cards:
            maid = re.search(r'id="st_area_card_(\d+)"', card)
            area = maid.group(1) if maid else "?"
            mname = re.search(r'今日签到\s*·\s*([^<]+)', card)
            name = mname.group(1).strip() if mname else f"大区{area}"
            mform = re.search(r'<form[^>]*id="st_signin_form_' + area + r'"[^>]*>.*?</form>',
                              card, re.S | re.I)
            if not mform:
                abnormal.append(f"{name}(无表单)")
                continue
            form = parse_form(mform.group(0))
            mbtn = re.search(r'<button[^>]*id="st_btn_signin_' + area + r'"[^>]*>(.*?)</button>',
                             card, re.S | re.I)
            btn_text = re.sub(r"<[^>]+>", "", mbtn.group(1)).strip() if mbtn else ""
            disabled = bool(mbtn and re.search(r'\bdisabled\b', mbtn.group(0), re.I))
            if disabled or "已签到" in btn_text:
                log(f"  [{name}] 今日已签到, 跳过")
                alldone.append(name)
                continue
            if btn_text and "签到" not in btn_text:
                log(f"  [{name}] 按钮状态异常[{btn_text}], 不提交")
                abnormal.append(f"{name}[{btn_text}]")
                continue
            data = dict(form["fields"])
            data.update(form["submits"])
            action = form["action"] or "staffcheckin.php?action=signin"
            log(f"  [{name}] 提交管理签到 -> POST {action}")
            r, resp = self.post(action, data,
                                headers={"Referer": self.base + "/staffcheckin.php"})
            self.dump("staff_punch_response", r.content)
            msg = extract_message(resp)
            if msg:
                log(f"  论坛提示: {msg}")
            r2, page2 = self.get("staffcheckin.php")
            m2 = re.search(r'<button[^>]*id="st_btn_signin_' + area + r'"[^>]*>(.*?)</button>',
                           page2, re.S | re.I)
            t2 = re.sub(r"<[^>]+>", "", m2.group(1)).strip() if m2 else ""
            d2 = bool(m2 and re.search(r'\bdisabled\b', m2.group(0), re.I))
            if d2 or "已签到" in t2:
                log(f"  ✅ [{name}] 管理签到成功")
                signed.append(name)
            else:
                raise RuntimeError(f"[{name}] 管理签到提交后未生效(按钮[{t2 or '禁用'}])")
        seg = []
        if signed:
            seg.append("签到成功:" + ",".join(signed))
        if alldone:
            seg.append("已签:" + ",".join(alldone))
        if abnormal:
            seg.append("异常跳过:" + ",".join(abnormal))
        return "; ".join(seg) if seg else "无状态"


def run_account(acct):
    """跑单个账号: 登录。返回结果 dict 和 Client"""
    entry = {"user": acct["user"], "login": "未执行", "punch": "未执行", "staff": "未执行"}
    c = None
    last_err = None
    for base in DOMAINS:
        try:
            c = Client(base, acct)
            c.login()
            entry["login"] = "成功"
            break
        except Exception as e:
            last_err = e
            logger.error(f"[{acct['user']}] 站点 {base} 登录失败: {e}")
            logger.error(traceback.format_exc())
            c = None
    if c is None:
        entry["login"] = "失败:" + _short(last_err or "未知")
    return entry, c


def _short(e, n=45):
    s = str(e).replace("\n", " ")
    return s[:n] + ("…" if len(s) > n else "")


def main():
    logger.info("=" * 60)
    logger.info(f"SIS 自动打卡启动 (环境: {'本地' if IS_LOCAL else 'GitHub Actions'})")
    logger.info(f"首签: {'开' if AT_MIDNIGHT else '关'} | DEBUG: {'开' if DEBUG else '关'} "
                f"| 推送: {'配置' if WXPUSHER_SPT else '未配置'}")
    accounts = load_accounts()
    if not accounts:
        logger.error("未找到任何账号配置")
        raise SystemExit(1)
    logger.info(f"共 {len(accounts)} 个账号: " + ", ".join(a["user"] for a in accounts))

    results = []
    mode = RUN_LABEL or ("首签" if AT_MIDNIGHT else "常规")

    if AT_MIDNIGHT:
        entries = []
        for n, acct in enumerate(accounts, 1):
            logger.info("=" * 60)
            logger.info(f"[预登录 {n}/{len(accounts)}] {acct['user']}")
            entry, c = run_account(acct)
            entries.append((entry, c))
            results.append(entry)
            if n < len(accounts):
                gap = random.randint(*ACCOUNT_GAP)
                logger.info(f"等待 {gap} 秒后预登录下一个账号 ...")
                time.sleep(gap)
        offset = next((c.server_offset for _, c in entries if c), 0.0)
        wait_for_midnight(offset)
        logger.info("0 点已到, 执行首签 ...")
        for entry, c in entries:
            if c is None:
                continue
            try:
                entry["punch"] = c.punch()
            except Exception as e:
                logger.error(f"[{entry['user']}] 普通打卡失败: {e}")
                logger.error(traceback.format_exc())
                entry["punch"] = "失败:" + _short(e)
            time.sleep(random.randint(2, 5))
        logger.info("普通首签结束, 开始管理打卡 ...")
        for entry, c in entries:
            if c is None:
                continue
            try:
                entry["staff"] = c.staff_punch()
            except Exception as e:
                logger.error(f"[{entry['user']}] 管理打卡失败: {e}")
                logger.error(traceback.format_exc())
                entry["staff"] = "失败:" + _short(e)
            time.sleep(random.randint(2, 5))
    else:
        for n, acct in enumerate(accounts, 1):
            logger.info("=" * 60)
            logger.info(f"账号 {n}/{len(accounts)}: {acct['user']}")
            entry, c = run_account(acct)
            if c is not None:
                try:
                    entry["punch"] = c.punch()
                except Exception as e:
                    logger.error(f"[{acct['user']}] 普通打卡失败: {e}")
                    logger.error(traceback.format_exc())
                    entry["punch"] = "失败:" + _short(e)
                try:
                    entry["staff"] = c.staff_punch()
                except Exception as e:
                    logger.error(f"[{acct['user']}] 管理打卡失败: {e}")
                    logger.error(traceback.format_exc())
                    entry["staff"] = "失败:" + _short(e)
            results.append(entry)
            if n < len(accounts):
                gap = random.randint(*ACCOUNT_GAP)
                logger.info(f"等待 {gap} 秒后处理下一个账号 ...")
                time.sleep(gap)

    logger.info("=" * 60)
    logger.info("执行汇总 (登录 | 普通打卡 | 管理打卡):")
    for r in results:
        logger.info(f"  {r['user']} | {r['login']} | {r['punch']} | {r['staff']}")

    title, content = build_report(results, mode)
    logger.info("推送内容:\n" + content)

    # 定时补签经常会因未满 5 小时或当天已完成而正常跳过；
    # 这类无操作轮次不推送，避免增加重试频率后产生大量重复通知。
    notify_needed = any(
        r["login"].startswith("失败")
        or r["punch"].startswith("失败")
        or (r["punch"].startswith("第") and "打卡成功" in r["punch"])
        or r["staff"].startswith("失败")
        or r["staff"].startswith("签到成功:")
        or r["staff"].startswith("异常跳过:")
        for r in results
    )
    if notify_needed:
        push_notify(title, content)
    else:
        logger.info("本轮无新签到或异常，仅检查后跳过，不发送推送")

    failed = [r["user"] for r in results
              if r["login"].startswith("失败") or r["punch"].startswith("失败")
              or r["punch"] == "未执行" or r["staff"].startswith("失败")]
    if failed:
        raise SystemExit("有失败项: " + ", ".join(failed))
    logger.info("全部账号处理完成 ✓")


if __name__ == "__main__":
    main()
