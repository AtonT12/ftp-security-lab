# 系统架构与协议设计

本文档描述 `ftp-sec-lab` MVP 的隔离实验拓扑、模块边界、FTP 状态机与双通道数据流、v2 安全策略接入点，以及健壮性/可测试性设计。对应 `ftp_spec.md` 第 4、5、7、9 节。

## 1. 实验拓扑（Docker Compose，spec 4.1）

```
                  ┌───────────────────────────── internal: true 172.28.0.0/24 ─┐
                  │                                                           │
  [client .20] ──┼──► [server .10:2121] ◄──► [attacker .21]                  │
  lftp/curl/      │       ▲  │  ▲ 网络命名空间共享                               │
  ftplib/custom   │       │  │  └── [tap]（tcpdump，network_mode: service:server）│
  CLI             │       │  └──────► [victim .30:9999,10000]（仅允许来自 .10）  │
                  │       └── 数据连接（PASV 回连或 PORT 主动连出）               │
                  └───────────────────────────────────────────────────────────┘
```

- 所有业务容器位于 `lab/docker-compose.yml` 定义的 `labnet`（`internal: true`，`172.28.0.0/24`），不向宿主机发布端口，也无外网路由。
- 固定 IP：server `172.28.0.10`、client `.20`、attacker `.21`、victim `.30`，使主动模式 `PORT` 回连地址确定可控（spec 13.1）。
- `tap` 通过 `network_mode: "service:server"` 共享 server 网络命名空间，用 `tcpdump` 抓取 2121 控制流与 1024–65535 临时数据端口；镜像内置 `procps` 以支持 `pkill -INT -x tcpdump` 正常排空 pcap 缓冲。
- `victim` 仅接受来自 `172.28.0.10` 的连接并写入 JSONL 日志；`9999/10000` 开放、`9998` 未监听，用于 E3 的开放/关闭端口 Oracle。
- 结果目录 `results/` 通过 bind mount 共享；client/attacker/tap/victim 读写各自需要的产物。

## 2. 代码模块与依赖方向

```
server/
  server.py            asyncio 入口：start_ftp_server()/build_policy()/build_logger()/CLI
  config.py            ServerConfig/TlsConfig + load_config()（外部 JSON）
  users.py             User + ensure_user_dirs()
  protocol.py          RFC 959 应答码常量 + reply()
  command_parser.py    TCP 分帧（CRLF 严格校验、长度上限、超长丢弃、空闲超时、半包）
  session.py           单连接会话：状态机、读循环、日志、PASV/PORT 数据状态、TLS 激活状态
  command_handler.py   命令分发与业务逻辑（USER/PASS/TYPE/PWD/CWD/CDUP/PASV/PORT/LIST/NLST/RETR/STOR/AUTH/PBSZ/PROT/...）
  data_connection.py   raw-socket PASV/PORT 数据通道 + 服务端 TLS 升级 + PendingDataConnection
  filesystem.py        根目录沙箱路径解析（Path.resolve 后 containment 检查）
  security.py          SecurityPolicy（baseline）/ V2Policy（I1/I2）（I3 TLS 开关与上下文）
client/
  connection.py        FTPConnection / FTPReply / FTPError / DataChannel（同步 socket，含 AUTH TLS、PROT P、PASV/PORT）
  commands.py          FTPClient 高层命令（login/pwd/cwd/list/nlst/retr/storbinary/get/put/...）
  cli.py               交互/管道脚本 CLI（connect/login/pwd/cd/ls/get/put/mode/quit）
attacks/
  lab_guard.py         白名单护栏（172.28.0.0/24 + 127.0.0.0/8 自测）
  e1_sniff/            capture.sh（tap 内 tcpdump）+ analyze.py（tshark 还原凭据/数据流 SHA-256）
  e2_bruteforce/       wordlist.txt（200 条合成弱口令）+ bruteforce.py（速率/421 统计）
  e3_bounce/           bounce.py（PORT 滥用 + 端口 Oracle）
  e4_hijack/, e5_fuzz/ 设计说明（选做）
scripts/
  benchmark.py         登录延迟 + 1KB/1MB/100MB 上传下载吞吐/SHA-256 校验
  report.py            从 results/* 生成 results/report.md（不编造缺失数字）
config/server.example.json  外部配置模板（实验室虚构账号、资源上限、TLS 开关）
lab/                   compose / Dockerfile.* / victim_echo_server.py / sample/greeting.txt
```

**解耦原则（NFR-6）**：`session.py` 不包含 baseline/v2 分支，所有策略差异通过 `SecurityPolicy` 对象与 TLS 可用性间接生效；协议解析、数据通道、文件系统各自独立、可单测。

## 3. 配置（NFR-3）

`config/server.example.json` 示例结构（所有凭据均为虚构实验室账号，不硬编码在源码）：

```json
{
  "server": {
    "host": "0.0.0.0", "port": 2121, "policy": "baseline",
    "max_command_line": 1024, "max_upload_bytes": 134217728,
    "idle_timeout_seconds": 300, "data_timeout_seconds": 10.0,
    "tls": {
      "certfile": "/certs/server.crt", "keyfile": "/certs/server.key",
      "require_tls_for_login": false, "require_prot_p": false
    }
  },
  "users": {
    "alice": {"password": "lab-secret-1", "root": "/data/alice"},
    "bob": {"password": "hunter2", "root": "/data/bob"}
  }
}
```

- `server.py` CLI：`python -m server.server --config PATH [--policy baseline|v2] [--host H] [--port P] [--log-path P]`。
- `tls.require_tls_for_login=true` 时 v2 对明文 `USER/PASS` 返回 `534 TLS required for login`；`require_prot_p=true` 时数据传输前未 `PROT P` 返回 534。默认均关闭，以便 E2/E3 在 v2 下分别独立展示 I2 与 I1（E1 的 v2 重跑客户端显式使用 `--tls --prot-p`）。

## 4. 命令集与应答码（FR-1..FR-10）

| 命令/行为 | baseline/v2 语义要点 | 主要应答 |
| --- | --- | --- |
| 连接建立 | 返回欢迎语 | 220 |
| `USER` / `PASS` | 严格状态机：`UNAUTHENTICATED → USER_PROVIDED → AUTHENTICATED`；登录前仅接受 `USER`、`PASS`、`QUIT`、`AUTH`（未知命令仍 502）；失败重置认证状态 | 331 / 230 / 530 / 503 / 501 / 534（v2 强制 TLS） |
| `SYST` | 固定系统标识 | 215 |
| `TYPE A` / `TYPE I` | 大小写不敏感；`TYPE A N` 容忍；其余 504 | 200 / 504 |
| `PWD` / `CWD` / `CDUP` | 严格路径规范化并限制在用户根目录；越界/不存在 550；根目录 `CDUP` 停留 `/` | 257 / 250 / 550 |
| `PASV` | 在会话本地 IP 的临时端口建立一次性监听；返回 `(h1,h2,h3,h4,p1,p2)`；新 PASV/PORT 关闭旧监听 | 227 |
| `PORT` | RFC 959 字面：6 个 0–255 八位组，任意 IP/端口；越界/语法错 501；baseline 不做目标校验（E3 基础）；v2 执行 I1 | 200 / 501 |
| `LIST` / `NLST` | 经数据连接发送目录列表/文件名；先 150，完成 226，失败 425/426/550；悬空 symlink 跳过 | 150 / 226 / 425 / 426 / 550 |
| `RETR` / `STOR` | 二进制/ASCII 传输表示（TYPE 状态记录）；`STOR` 写同目录临时文件并在干净 EOF 后 `os.replace` 原子提交 | 150 / 226 / 425 / 426 / 550 / 552 |
| `QUIT` | 221 并关闭会话、释放 PASV 监听/数据资源 | 221 |
| `AUTH TLS` / `AUTH SSL` | v2 且配置证书时：234 后在控制连接升级 TLS；baseline 或未配置：502 | 234 / 502 / 503 |
| `PBSZ 0` / `PROT P/C` | 仅 TLS 激活后允许；`PBSZ 0` 200，`PBSZ` 其他参数 504；`PROT P` 启用数据 TLS，`PROT C` 清除，其他 504 | 200 / 504 / 534 |
| `NOOP` / `HELP` | 兼容性辅助 | 200 / 214 |
| `EPSV` / `FEAT` / 未知命令 | 规范要求返回标准错误、不崩溃、不破坏状态（现代客户端收到 502 会回退 PASV） | 502 |

**健壮性（NFR-4）**：`CommandLineReader` 要求严格 `\r\n`；超过 `max_command_line`（1024 字节含 CRLF）的行被有界丢弃到行尾并回 `500`，>1MB 无换行则关闭该会话；TCP 半包/粘包由缓冲跨 `read()` 处理；空行/裸 LF 回 500 且会话继续；控制空闲超时回 `421` 并关闭。`STOR` 在超时、RST、写盘失败、超限时返回 `426/552` 且不破坏旧文件、不遗留 `.part-*` 临时文件。客户端在 `PROT P` 下仅发 FIN 不带 `close_notify` 时（如 lftp 小文件上传），服务端通过 `ctx.num_tickets = 0` 避免 TLS 1.3 post-handshake ticket 与 FIN 竞态成 RST，并把 `SSLEOFError`/`unexpected eof` 视为流结束，先抽取 `StreamReader` 已解密缓冲字节再原子提交；TCP RST（含 TLS RST）、明文 RST 仍走 426 中断并保留旧文件。`AUTH TLS` 升级前若 parser/StreamReader 已有流水线明文输入，服务端 fail-closed 拒绝并关闭会话。

## 5. 双通道通信与数据通道 TLS（I3a/I3b，RFC 4217 风格）

### 5.1 控制连接 TLS（I3a）

1. 客户端发送 `AUTH TLS`（或 `AUTH SSL`）。
2. 服务端回 `234` 后调用 `StreamWriter.start_tls(server_context)` 完成服务端 TLS 握手；状态保持未认证，随后重新 `USER/PASS`。
3. `PBSZ 0`、`PROT P|C` 仅在 TLS 已激活后生效；`require_tls_for_login` 可强制登录前必须 TLS。
4. 证书为 lab 构建期 `openssl` 生成的自签证书（CN=`ftp_server`，SAN `IP:172.28.0.10`），客户端/测试以 `verify=False` 连接（`--insecure`）；生产不应如此。

### 5.2 数据通道 TLS（I3b）

- 按 RFC 4217 §7，**FTP Client 永远是 TLS client，FTP Server 永远是 TLS server**，无论 TCP 由谁发起（PASV 由客户端 connect，PORT 由服务端 connect）。
- 被动模式：`PASV` 建立 raw nonblocking 监听 socket，`loop.sock_accept()` 接受后保留裸 socket，不提前创建 `StreamReader`；若 `PROT P` 已开启，后台立即启动服务端 TLS 握手任务（支持 curl/lftp/自写客户端在发送传输命令前就发出 ClientHello），但发送 `150` 不等待握手完成；`_begin_transfer` 在 `150` 之后 `finalize` 并等待握手。
- 主动模式：`PORT` 保存目标；传输命令到来时用 `loop.sock_connect` 建立裸 socket，发送 `150`，随后以 `loop.connect_accepted_socket(..., ssl=ctx, server_side=True)` 包装为服务端 TLS；支持客户端在 150 前/后任一时刻开始握手。
- **关键工程发现**：若使用 `asyncio.start_server`/`open_connection` 的 StreamReader 先接收原始字节，客户端提前发送的 TLS ClientHello 会被消费进 `StreamReader._buffer`，之后的 `start_tls()` 无法看到它，导致 `426 data connection TLS upgrade failed`。因此数据通道统一采用 raw socket + 延迟到 `connect_accepted_socket(..., ssl=...)` 建立 TLS 传输（见 `server/data_connection.py` 注释）。
- 关闭：收到干净 EOF 则正常 226；TLS 客户端未发 `close_notify` 的异常 EOF 在 PROT P 下按流结束处理并先排空解密缓冲；超时/错误仍 426。

## 6. v2 安全策略（`server/security.py`）

- **I1（E3）**：
  - `V2Policy.validate_port_target(control_peer_ip, ip, port)`：目标 IP 必须等于控制连接对端 IP，且端口 `>= 1024`，否则 501。
  - `validate_pasv_peer(control_peer_ip, data_peer_ip)`：PASV 监听仅接受来自控制连接对端 IP 的数据连接；异源连接被关闭且监听继续等待直到超时。baseline 两者均放行，以保留 E3 原始可复现性。
- **I2（E2）**：共享 `V2Policy` 实例维护 `(peer_ip, username) → {failures, locked_until}`；每次失败 `backoff = min(2.0 * 2^(failures-1), 120.0)` 秒；锁定期登录回 `421 too many attempts, retry in Ns`；成功登录清零。时钟可注入（`clock=`）以便单测。
- **I3a/I3b（E1）**：`ServerConfig.tls` 提供证书路径与两个强制开关；`SecurityPolicy.allows_tls` 决定是否启用 TLS 命令面，baseline 始终 502。
- 策略只在 `SecurityPolicy` 中实现；会话/命令处理代码对 baseline 与 v2 相同（TLS 接线由 `allows_tls` 与配置控制）。

## 7. 审计日志（NFR-2）

- 每行一个 JSON 对象（JSON Lines），文件默认 `/app/results/server.jsonl`，同时写 stdout。
- 关键字段：`ts`、`session`/`session_id`、`peer_ip`/`peer_port`、`dir`（`recv`/`send`）、`command`、`arg`、`line`、`code`；认证结果 `auth_result`（`success`/`failure`/`locked`/`tls_required`/`bad_sequence`）；文件操作 `file` 与错误 `error`；服务启动 `listening`/`server_start`。
- `PASS` 参数在进入日志前被替换为 `PASS ***`；测试断言真实口令从不出现在日志中。

## 8. 客户端与实验脚本

- `client/connection.py`：同步 socket 控制连接与数据通道封装，支持多行应答、`AUTH TLS`、`PBSZ/PROT`、PASV/PORT 及数据 TLS client 角色（主动模式 accept 后同样 client wrap），供 CLI 与攻击脚本复用。
- `client/commands.py`：高层 `FTPClient`；`get/put` 使用 `TYPE I`、流式读写并返回字节数；上传结束时对 TLS socket 执行 `unwrap()` 发送 close_notify。
- `attacks/e1_sniff/analyze.py`：调用 `tshark -d tcp.port==2121,ftp` 解码自定义端口 FTP，提取 USER/PASS 与数据流 payload，按 SHA-256 与样例文件比对；TLS 密文无匹配。
- `attacks/e2_bruteforce/bruteforce.py`：每次尝试新建 `FTPConnection`，记录 JSONL 与 summary JSON（尝试次数、速率、首次命中耗时、421 计数、应答码直方图）；不因 421 睡眠，以便量化阻断率。
- `attacks/e3_bounce/bounce.py`：登录遇 421 时解析 `retry in Ns` 等待重试（隔离 I2 对 E3 的干扰）；逐端口发送 `PORT`+`LIST`，以首个 LIST 应答是否为 150/125 判定 Oracle。
- `scripts/benchmark.py`：各尺寸确定性伪随机文件（`random.Random(42)`），测量登录延迟（含 TLS/握手/PBSZ/PROT）与上传/下载时长、MiB/s、SHA-256 完整性。
- `scripts/report.py`：仅从 `results/` 读 JSON/JSONL/文本，生成 `results/report.md`；缺失文件写 `N/A (missing ...)` 不编造数字。

## 9. 测试与一键复现

- 单元/协议测试（无需 Docker）：`tests/test_authentication.py`、`test_commands.py`、`test_file_transfer.py`、`test_filesystem_security.py`、`test_protocol_errors.py`，共享 `tests/conftest.py` 的进程内 asyncio server、临时用户根目录、日志捕获、TLS 自签证书夹具与原始协议助手。
- 互操作：`tests/test_interop.py` 在 `FTP_HOST` 设置且 `FTP_POLICY=baseline|v2` 时，用 ftplib、lftp、curl 验证 PASSIVE/PORT 的登录、列目录、上传、下载与哈希一致性；无 `FTP_HOST` 时整模块跳过。
- `Makefile` 目标：`build`、`lab-up`（构建+等待 server 2121 与 victim 9999 就绪）、`lab-down`、`test`、`test-interop`、`exp-e1/e2/e3`（对当前运行环境）、`exp-baseline`/`exp-v2`（重置实验网并跑 E1–E3+互操作）、`bench`/`bench-baseline`/`bench-v2`、`exp-all`（串行执行 baseline→v2→bench→report）、`report`、`logs`、`clean`。

## 10. 已知边界与残余风险

- 数据通道无 `close_notify` 的 EOF 在 PROT P 下被视为传输结束；FTP 本身无长度字段，无法仅靠 TLS 层区分“正常 abrupt close”与“截断”，这是为兼容 lftp 等客户端的取舍（已记录）。
- 未实现可选 `E4` 数据连接劫持实验脚本与独立 `E5` fuzzer（E5 类别已融入协议错误回归）；`I4`、`I5` 仅作设计讨论。
- `curl` 在当前容器版本中主动模式 FTPS（`-P - --ftp-ssl-reqd`）从不发送数据通道 ClientHello，服务端按 RFC 4217 等待 TLS client 后 10s 返回 426；测试标记为仅 v2 xfail，baseline 主动模式正常。详见 `docs/security_analysis.md`。
- 强制 TLS 登录/强制 PROT P 为配置选项，默认在 lab 关闭以保持 E2/E3 的独立性；部署时应开启。
