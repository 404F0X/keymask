本项目由 https://linux.do 的各位佬们赞助编写

# keymask

本地密钥脱敏代理。放在 LLM 客户端和上游 API 之间：发出去的请求里的密钥换成占位符，返回的占位符换回真值。模型和中转站看到的只有 `__SEC_xxxxxxxxxxxx__`。

```
客户端 --(真值)--> keymask --(占位符)--> 上游 API
客户端 <--(真值)-- keymask <--(占位符)-- 上游 API
```

定位是**防君子不防小人**：挡的是"密钥被远端看见"，挡不住"模型有意把密钥用出去"。

## 特性

- 单文件，只依赖 aiohttp；纯网络层，不用 hook 客户端
- 不挑格式：Anthropic Messages / OpenAI Chat Completions 测过，其他 JSON 接口按通用规则处理
- **签名安全**：`signature` / `thoughtSignature` / `encrypted_content` 不碰；thinking 回传时字节级还原，签名照样有效
- 流式：占位符被切在两个 delta 之间会自动拼回；工具参数整段扣到块结束再决定
- 密钥的 base64（3 种偏移）/ base64url / URL 编码 / hex / JSON 转义变体一并替换
- 自动发现：内置常见前缀（`sk-`、`ghp_`、`AKIA`、`AIza`、JWT…）+ 高熵 token
- 自定义正则规则，改完自动重载
- 工具调用里出现未放行主机或网络命令时，不还原占位符
- 请求体解析失败直接拒绝转发，不会把没扫过的明文发出去

## 安装

```
git clone https://github.com/404F0X/keymask
cd keymask
pip install -r requirements.txt
```

## 使用

```
python keymask.py --upstream https://api.anthropic.com \
    --env-file .env \
    --rules rules.txt \
    --allow-host api.anthropic.com
```

然后把客户端的 base URL 指到 `http://127.0.0.1:8787`，例如：

```
set ANTHROPIC_BASE_URL=http://127.0.0.1:8787        # Windows cmd
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787     # bash
```

### 参数

| 参数 | 说明 |
|---|---|
| `--upstream` | 上游地址（必填） |
| `--host` / `--port` | 监听地址，默认 `127.0.0.1:8787` |
| `--secrets FILE` | 密钥列表，每行一个 |
| `--env-file FILE` | 从 .env 导入所有值（长度 ≥ 8），可多次 |
| `--rules FILE` | 自定义规则文件，修改后自动重载 |
| `--rule REGEX` | 额外规则，写法同规则文件一行，可多次 |
| `--no-builtin` | 只用自定义规则 |
| `--no-discover` | 关闭自动发现，只替换手动登记的密钥 |
| `--allow-host HOST` | 工具参数里允许还原密钥的主机（含子域），可多次 |
| `--tool-restore` | `policy`（默认）/ `always` / `never` |
| `--state-dir` | 状态目录，默认 `~/.keymask` |

### 规则文件

```
# 命中就登记；有捕获组时只登记第 1 组
(?i)(?:key|token|secret|passw(?:or)?d|auth)\w*["']?\s*[:=]\s*["']?([0-9a-fA-F]{32,})

# ! 开头是忽略规则，对内置规则也生效
!(?i)example|dummy|placeholder
```

完整示例见 [`rules.example.txt`](rules.example.txt)。

## 注意

- `~/.keymask/vault.json` 里是**明文**密钥映射，需要保留：重启后旧对话的 thinking 要靠它换回占位符，否则签名会失效。别提交、别同步到网盘。
- `--allow-host` 只放具体的 API 端点。`github.com` 这类能上传用户内容的域名放进去，等于给了外泄通道。

## 不防的

- 模型先把真值写进文件、再从文件发出去（两步外泄）
- 由密钥派生的值（HMAC 签名、JWT 签名等）
- 截图里的密钥
- 被切成多段、每段都很短的密钥
- 没登记、又不满足任何规则的密钥（低熵密码之类）
- 绕过网络命令检测的写法（`$(echo …|base64 -d)`、拼接 URL、直接写 IP）
- 客户端不经过 base URL 的其他出口（遥测、错误上报）

## 测试

```
python tests/test_keymask.py
```
