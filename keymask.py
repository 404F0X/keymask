#!/usr/bin/env python3
"""
keymask - 本地密钥脱敏代理（防君子不防小人的轻量版）

  客户端 --(真值)--> keymask --(占位符)--> 上游 API
  客户端 <--(真值)-- keymask <--(占位符)-- 上游 API

- 出站：扫描请求 JSON 里的所有字符串，把已知密钥（含 base64/url/hex/json 变体）替换成
  __SEC_xxxxxxxxxxxx__；在非 assistant 内容里自动发现新的高熵 token 并登记。
- 入站：把占位符还原成真值。工具调用参数按策略决定是否还原（默认：出现未放行的
  主机或网络命令时不还原）。
- 签名字段（signature / thoughtSignature / encrypted_content / data）和各种 id 不碰；
  assistant 内容里只做精确的反向替换，不做发现，保证 thinking 字节级还原、签名有效。
- 流式：占位符被切在两个 delta 之间时会先扣住，拼完再还原；工具参数整段扣到块结束
  再做策略判断。

不防的：模型先把真值写进文件、再从文件发出去这种两步外泄；由密钥派生的值（HMAC、JWT
签名等）；你没登记、熵又不够高的密钥。
"""
import argparse
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets as _secrets
import string
import urllib.parse
import zlib
from collections import Counter

from aiohttp import ClientSession, ClientTimeout, web

log = logging.getLogger("keymask")

PH_PREFIX = "__SEC_"
PH_RE = re.compile(r"__SEC_[0-9a-f]{12}__")
PH_TEMPLATE = "__SEC_" + "h" * 12 + "__"

# 这些字段的值不扫描、不替换（签名/加密内容/二进制/各种 id）
SKIP_KEYS = {
    "signature", "thoughtSignature", "thought_signature", "encrypted_content",
    "data", "id", "tool_use_id", "tool_call_id", "call_id", "model", "type",
    "role", "name", "stop_reason", "finish_reason", "media_type", "mime_type",
    "mimeType",
}
# 流式中会被切碎的字段
STREAM_KEYS = {"text", "thinking", "partial_json", "arguments", "content",
               "reasoning_content", "reasoning"}
# 内容本身是 JSON 文本的字段：插入真值时要做 JSON 转义；整段扣住再判断
ARGS_KEYS = {"partial_json", "arguments"}
TOOL_TYPES = {"tool_use", "server_tool_use", "function_call"}
ASSISTANT_ROLES = {"assistant", "model"}
ASSISTANT_TYPES = {"reasoning", "function_call", "thinking", "redacted_thinking", "tool_use"}

KNOWN_RE = re.compile(
    r"sk-ant-[A-Za-z0-9_\-]{20,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}"
    r"|glpat-[A-Za-z0-9_\-]{20,}"
    r"|xox[abpsr]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
)
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/]{20,}={0,2}")   # '=' 只允许出现在末尾，避免吞掉 KEY=VALUE
IGNORE_PREFIXES = ("__SEC_", "toolu_", "srvtoolu_", "msg_", "call_", "chatcmpl-", "req_", "resp_", "rs_", "fc_")
WORDISH_RE = re.compile(r"[a-z]{4,}|[A-Z][a-z]{3,}")
NET_CMD_RE = re.compile(
    r"\b(curl|wget|nc|ncat|netcat|scp|sftp|ssh|rsync|ftp|telnet|socat|"
    r"Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b"
    r"|requests\.|urllib|http\.client|fetch\(|socket\.|axios|httpx"
)
URL_HOST_RE = re.compile(r"(?:https?|wss?|ftp)://([A-Za-z0-9.\-]+)")


# ---------------------------------------------------------------- 检测

def entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_secret(t):
    if not 20 <= len(t) <= 256 or t.startswith(IGNORE_PREFIXES):
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", t):                      # git sha / 哈希
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", t):  # uuid
        return False
    if sum(map(len, WORDISH_RE.findall(t))) / len(t) > 0.4:  # 像标识符/路径
        return False
    if not (re.search(r"[a-z]", t) and re.search(r"[A-Z]", t)):
        return False
    if sum(ch.isdigit() for ch in t) < 2:
        return False
    return entropy(t) >= (3.9 if len(t) >= 32 else 4.1)


def discover(s):
    """内置规则：已知前缀 + 熵。"""
    found = set(KNOWN_RE.findall(s))
    for m in TOKEN_RE.finditer(s):
        t = m.group().strip("=")
        if looks_secret(t):
            found.add(t)
    return found


class Detector:
    """
    内置规则 + 自定义规则文件（改了自动重载）。规则文件每行一条：
        正则            命中即登记；有捕获组时只登记第 1 组
        !正则           忽略：候选值被它 search 到就不登记（对内置规则同样生效）
        # 注释 / 空行
    """

    def __init__(self, rules_file=None, extra=(), builtin=True):
        self.rules_file, self.extra, self.builtin = rules_file, list(extra), builtin
        self.match, self.ignore, self._mtime = [], [], None
        self.reload(force=True)

    def reload(self, force=False):
        lines = list(self.extra)
        if self.rules_file:
            try:
                mt = os.path.getmtime(self.rules_file)
            except OSError:
                mt = None
            if not force and mt == self._mtime:
                return
            self._mtime = mt
            if mt is not None:
                with open(self.rules_file, encoding="utf-8") as f:
                    lines += f.read().splitlines()
        elif not force:
            return
        match, ignore = [], []
        for i, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            neg = line.startswith("!")
            try:
                rx = re.compile(line[1:] if neg else line)
            except re.error as e:
                log.error("规则第 %d 行无效，已跳过：%s (%s)", i, line, e)
                continue
            (ignore if neg else match).append(rx)
        self.match, self.ignore = match, ignore
        log.info("规则：自定义 %d 条，忽略 %d 条，内置%s", len(match), len(ignore), "开" if self.builtin else "关")

    def __call__(self, s):
        self.reload()
        found = discover(s) if self.builtin else set()
        for rx in self.match:
            for m in rx.finditer(s):
                v = m.group(1) if rx.groups else m.group()
                if v and len(v) >= 8:
                    found.add(v)
        return {v for v in found if not any(rx.search(v) for rx in self.ignore)}


def variants(v):
    """同一密钥常见的编码形态，各自登记成独立条目，保证还原时字节一致。"""
    b = v.encode()
    out = {urllib.parse.quote(v, safe=""), b.hex(), json.dumps(v)[1:-1]}
    for off, start in ((0, 0), (1, 2), (2, 3)):
        enc = base64.b64encode(b"\0" * off + b).decode()
        frag = enc[start:((off + len(b)) * 8) // 6]
        if len(frag) >= 12:
            out.add(frag)
            out.add(frag.replace("+", "-").replace("/", "_"))
    out.discard(v)
    return {x for x in out if len(x) >= 8}


def mask_preview(v):
    return f"{v[:4]}…({len(v)})"


# ---------------------------------------------------------------- 保险库

class Vault:
    def __init__(self, state_dir):
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "vault.json")
        salt_path = os.path.join(state_dir, "salt.bin")
        if not os.path.exists(salt_path):
            with open(salt_path, "wb") as f:
                f.write(_secrets.token_bytes(32))
            _chmod600(salt_path)
        with open(salt_path, "rb") as f:
            self.salt = f.read()
        self.p2v = {}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.p2v = json.load(f)
        self.v2p = {v: p for p, v in self.p2v.items()}
        self._re = None

    def placeholder(self, v):
        return PH_PREFIX + hmac.new(self.salt, v.encode(), hashlib.sha256).hexdigest()[:12] + "__"

    def add(self, v, source="", with_variants=True):
        if len(v) < 8 or v in self.v2p:
            return False
        p = self.placeholder(v)
        self.v2p[v], self.p2v[p] = p, v
        if with_variants:
            for x in variants(v):
                self.add(x, with_variants=False)
            log.info("登记密钥 %s %s", mask_preview(v), source)
        self._re = None
        return True

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.p2v, f)
        _chmod600(tmp)
        os.replace(tmp, self.path)

    def mask(self, s):
        if not self.v2p:
            return s
        if self._re is None:
            keys = sorted(self.v2p, key=len, reverse=True)
            self._re = re.compile("|".join(map(re.escape, keys)))
        return self._re.sub(lambda m: self.v2p[m.group()], s)

    def unmask(self, s, json_escape=False):
        def rep(m):
            v = self.p2v.get(m.group())
            if v is None:
                return m.group()
            return json.dumps(v)[1:-1] if json_escape else v
        return PH_RE.sub(rep, s)


def _chmod600(p):
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


# ---------------------------------------------------------------- 策略

class Policy:
    def __init__(self, mode, allow_hosts):
        self.mode = mode
        self.allow = {h.lower() for h in allow_hosts} | {"localhost", "127.0.0.1", "::1"}

    def host_ok(self, h):
        h = h.lower()
        return any(h == a or h.endswith("." + a) for a in self.allow)

    def allow_restore(self, text):
        """text 是还原前（含占位符）的工具参数。"""
        if not PH_RE.search(text) or self.mode == "always":
            return True
        if self.mode == "never":
            return False
        hosts = URL_HOST_RE.findall(text)
        bad = [h for h in hosts if not self.host_ok(h)]
        if bad:
            log.warning("工具参数含未放行主机 %s，保留占位符", bad)
            return False
        if NET_CMD_RE.search(text) and not hosts:
            log.warning("工具参数含网络命令但没有可识别的放行地址，保留占位符")
            return False
        return True


# ---------------------------------------------------------------- 遍历

def iter_strings(o, assistant=False, skip=False):
    """产出 (容器, 键, 值, 是否assistant内容, 是否跳过)。"""
    if isinstance(o, dict):
        a = assistant or o.get("role") in ASSISTANT_ROLES or o.get("type") in ASSISTANT_TYPES
        for k, v in o.items():
            sk = skip or k in SKIP_KEYS
            if isinstance(v, str):
                yield o, k, v, a, sk
            elif isinstance(v, (dict, list)):
                yield from iter_strings(v, a, sk)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            if isinstance(v, str):
                yield o, i, v, assistant, skip
            elif isinstance(v, (dict, list)):
                yield from iter_strings(v, assistant, skip)


def mask_request(obj, vault, detector=None):
    items = [x for x in iter_strings(obj) if not x[4]]
    if detector:
        assistant_blob = "\n".join(v for _, _, v, a, _ in items if a)
        changed = False
        for _, _, v, a, _ in items:
            if a:
                continue
            for t in detector(v):
                # 模型自己写出来过的串不算秘密（否则会改动它的 thinking，签名失效）
                if t in assistant_blob:
                    continue
                changed |= vault.add(t, "(自动发现)")
        if changed:
            vault.save()
    n = 0
    for c, k, v, _, _ in items:
        m = vault.mask(v)
        if m != v:
            c[k] = m
            n += 1
    return n


def unmask_obj(o, vault, policy, in_tool=False):
    """非流式响应：原地还原。"""
    if isinstance(o, dict):
        tool = in_tool or o.get("type") in TOOL_TYPES
        for k, v in list(o.items()):
            if k in ("signature", "thoughtSignature", "thought_signature", "encrypted_content", "data"):
                continue
            if isinstance(v, str):
                if k in ARGS_KEYS:
                    if policy.allow_restore(v):
                        o[k] = vault.unmask(v, json_escape=True)
                elif not tool:
                    o[k] = vault.unmask(v)
            elif tool and k in ("input", "args") and isinstance(v, (dict, list)):
                if policy.allow_restore(json.dumps(v, ensure_ascii=False)):
                    unmask_obj(v, vault, policy, in_tool=False)
            elif k in ("functionCall", "function_call") and isinstance(v, dict):
                unmask_obj(v, vault, policy, in_tool=True)
            elif isinstance(v, (dict, list)):
                unmask_obj(v, vault, policy, tool)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            if isinstance(v, str):
                if not in_tool:
                    o[i] = vault.unmask(v)
            else:
                unmask_obj(v, vault, policy, in_tool)


def stream_strings(o, path=()):
    """流式事件里可被切碎的字符串，key 路径里用兄弟字段 index 区分并行块。"""
    out = []
    if isinstance(o, dict):
        if "index" in o and isinstance(o["index"], int):
            path = path + (f"#{o['index']}",)
        for k, v in o.items():
            if k in SKIP_KEYS:
                continue
            if isinstance(v, str) and k in STREAM_KEYS:
                out.append((o, k, path + (k,), v))
            elif isinstance(v, (dict, list)):
                out += stream_strings(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            if isinstance(v, (dict, list)):
                sub = path if isinstance(v, dict) and "index" in v else path + (i,)
                out += stream_strings(v, sub)
    return out


def partial_tail(s):
    """s 末尾是否是某个占位符的前缀（可能被切断）。"""
    for n in range(min(len(PH_TEMPLATE) - 1, len(s)), 0, -1):
        suf = s[-n:]
        if all((ch in "0123456789abcdef") if t == "h" else ch == t
               for ch, t in zip(suf, PH_TEMPLATE)):
            return True
    return False


def has_terminal(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("finish_reason", "stop_reason") and v is not None:
                return True
            if k == "usage" and v:
                return True
            if isinstance(v, (dict, list)) and has_terminal(v):
                return True
    elif isinstance(o, list):
        return any(has_terminal(v) for v in o)
    return False


class SSEUnmasker:
    def __init__(self, vault, policy):
        self.vault, self.policy = vault, policy
        self.buf = ""
        self.held = {}  # path -> [obj, other_lines, container, key]

    def feed(self, chunk):
        self.buf += chunk.decode("utf-8", errors="surrogatepass").replace("\r\n", "\n")
        out = []
        while "\n\n" in self.buf:
            block, self.buf = self.buf.split("\n\n", 1)
            out.append(self._event(block))
        return "".join(out).encode()

    def finish(self):
        out = self._release_all()
        if self.buf:
            out += self.buf
            self.buf = ""
        return out.encode()

    @staticmethod
    def _emit(obj, other):
        lines = other + ["data: " + json.dumps(obj, ensure_ascii=False, separators=(",", ":"))]
        return "\n".join(lines) + "\n\n"

    def _release(self, path):
        obj, other, c, k = self.held.pop(path)
        s = c[k]
        if k in ARGS_KEYS:
            if self.policy.allow_restore(s):
                c[k] = self.vault.unmask(s, json_escape=True)
        else:
            c[k] = self.vault.unmask(s)
        return self._emit(obj, other)

    def _release_all(self):
        return "".join(self._release(p) for p in list(self.held))

    def _event(self, block):
        lines = block.split("\n")
        data = [l[5:].lstrip(" ") for l in lines if l.startswith("data:")]
        other = [l for l in lines if not l.startswith("data:")]
        if not data:
            return block + "\n\n"
        try:
            obj = json.loads("\n".join(data))
        except ValueError:                      # 比如 [DONE]
            return self._release_all() + block + "\n\n"
        if not isinstance(obj, (dict, list)):
            return self._release_all() + block + "\n\n"
        if isinstance(obj, dict) and obj.get("type") == "ping":
            return block + "\n\n"               # 心跳不触发释放

        ns = [x for x in stream_strings(obj) if x[3]]
        if not ns:
            out = self._release_all()
            unmask_obj(obj, self.vault, self.policy)
            return out + self._emit(obj, other)

        out = ""
        merged = False
        for c, k, path, v in ns:
            if path in self.held:
                h = self.held[path]
                h[2][h[3]] += v
                c[k] = ""
                merged = True
                if h[3] not in ARGS_KEYS and not partial_tail(h[2][h[3]]):
                    out += self._release(path)
        rest = [x for x in ns if x[0][x[1]]]
        if merged and not rest and not has_terminal(obj):
            return out                           # 内容已并入被扣住的事件
        if len(rest) == 1:
            c, k, path, v = rest[0]
            if k in ARGS_KEYS or partial_tail(v):
                self.held[path] = [obj, other, c, k]
                return out
        if has_terminal(obj):
            out += self._release_all()
        for c, k, path, v in rest:
            if k in ARGS_KEYS:
                if self.policy.allow_restore(v):
                    c[k] = self.vault.unmask(v, json_escape=True)
            else:
                c[k] = self.vault.unmask(v)
        return out + self._emit(obj, other)


# ---------------------------------------------------------------- 代理

HOP = {"host", "content-length", "transfer-encoding", "connection", "keep-alive",
       "accept-encoding", "content-encoding", "proxy-connection", "upgrade", "te", "trailer"}


def make_app(upstream, vault, policy, detector):
    upstream = upstream.rstrip("/")

    async def on_startup(app):
        app["session"] = ClientSession(timeout=ClientTimeout(total=None, sock_read=600), auto_decompress=True)

    async def on_cleanup(app):
        await app["session"].close()

    async def handler(req):
        body = await req.read()
        ctype = req.headers.get("Content-Type", "")
        cenc = req.headers.get("Content-Encoding", "").lower().strip()
        if body and "json" in ctype:
            # 解析不了就拒绝转发，绝不把没扫过的 JSON 原样发出去
            # aiohttp 通常已自动解压；只在数据仍是压缩态时自己解
            try:
                if body[:2] == b"\x1f\x8b":
                    body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
                elif cenc == "deflate" and body[:1] not in (b"{", b"["):
                    body = zlib.decompress(body)
                obj = json.loads(body)
            except (ValueError, zlib.error) as e:
                log.error("出站 %s：请求体无法解析，已拒绝转发（%s）", req.path, e)
                return web.json_response({"error": f"keymask: 请求体无法解析，已拒绝转发: {e}"}, status=400)
            n = mask_request(obj, vault, detector)
            if n:
                log.info("出站 %s：替换了 %d 处", req.path, n)
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        headers = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
        headers["Accept-Encoding"] = "identity"
        url = upstream + req.rel_url.path_qs

        async with req.app["session"].request(req.method, url, headers=headers, data=body or None) as r:
            rh = {k: v for k, v in r.headers.items() if k.lower() not in HOP}
            rtype = r.headers.get("Content-Type", "")
            if "text/event-stream" in rtype:
                resp = web.StreamResponse(status=r.status, headers=rh)
                await resp.prepare(req)
                sse = SSEUnmasker(vault, policy)
                async for chunk in r.content.iter_any():
                    out = sse.feed(chunk)
                    if out:
                        await resp.write(out)
                tail = sse.finish()
                if tail:
                    await resp.write(tail)
                await resp.write_eof()
                return resp
            data = await r.read()
            if "json" in rtype:
                try:
                    obj = json.loads(data)
                    unmask_obj(obj, vault, policy)
                    data = json.dumps(obj, ensure_ascii=False).encode()
                except ValueError:
                    pass
            return web.Response(status=r.status, headers=rh, body=data)

    app = web.Application(client_max_size=256 * 1024 * 1024)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", handler)
    return app


def load_env_file(path):
    vals = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            v = line.split("=", 1)[1].strip().strip("'\"")
            if len(v) >= 8:
                vals.append(v)
    return vals


def main():
    ap = argparse.ArgumentParser(description="本地密钥脱敏代理")
    ap.add_argument("--upstream", required=True, help="上游地址，如 https://api.anthropic.com")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--secrets", help="密钥列表文件，每行一个，# 开头为注释")
    ap.add_argument("--env-file", action="append", default=[], help="从 .env 导入值，可多次")
    ap.add_argument("--allow-host", action="append", default=[], help="工具参数里允许还原的主机，可多次")
    ap.add_argument("--tool-restore", choices=["policy", "always", "never"], default="policy")
    ap.add_argument("--no-discover", action="store_true", help="关闭自动发现（内置和自定义规则都不跑）")
    ap.add_argument("--no-builtin", action="store_true", help="只用自定义规则，不用内置前缀/熵规则")
    ap.add_argument("--rules", help="自定义规则文件，修改后自动重载")
    ap.add_argument("--rule", action="append", default=[], help="额外规则，写法同规则文件一行，可多次")
    ap.add_argument("--state-dir", default=os.path.join(os.path.expanduser("~"), ".keymask"))
    a = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    vault = Vault(a.state_dir)
    static = []
    if a.secrets:
        with open(a.secrets, encoding="utf-8") as f:
            static += [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    for p in a.env_file:
        static += load_env_file(p)
    for v in static:
        vault.add(v, "(静态)")
    vault.save()
    log.info("保险库共 %d 条（含变体），上游 %s", len(vault.p2v), a.upstream)
    detector = None if a.no_discover else Detector(a.rules, a.rule, builtin=not a.no_builtin)
    web.run_app(make_app(a.upstream, vault, Policy(a.tool_restore, a.allow_host), detector),
                host=a.host, port=a.port, print=None)


if __name__ == "__main__":
    main()
