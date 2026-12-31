# FTP 安全项目：学习、复现与科研入门计划

**周期**：15 个学习日，每天约 3 小时（合计约 45 小时）  
**工作区**：在 `my-ftp-sec-lab` 从零手写复现；`ftp-sec-lab` 作为已完成参考库（仅用于对照设计、排查卡点与验收，**不要直接复制粘贴**）  
**需求基准**：[ftp_spec.md](ftp_spec.md)（两个仓库完全一致）  
**导师配合方式**：先学概念与协议 → 你自己设计并编写 → 导师 Review 代码/跑测试/追问边界 → 达标后与参考库 `ftp-sec-lab` 对比总结

> **安全与伦理红线**：本项目所有抓包、爆破、Bounce 攻击实验**仅允许**在自建的 `internal: true` 隔离 Docker 网络（`172.28.0.0/24`）或本机回环（`127.0.0.0/8`）进行；所有攻击脚本必须经过 `attacks/lab_guard.py` 校验，仅接受 IP 字面量（防 DNS rebinding），严禁指向任何真实服务器或公网地址。

---

## 0. 起点画像与节奏校准

| 维度 | 当前基础 | 计划中的教学策略 |
| --- | --- | --- |
| **Git** | 非常熟悉 | 不讲基础命令；每天只给清晰的提交检查点（Conventional Commits），便于回溯与对比 baseline/v2 |
| **Python `asyncio`** | 略知皮毛 | 在 P2（Day 3–6）逐层拆解：协程/`await` → `StreamReader`/`StreamWriter` → `Future`/任务取消/超时 → `start_tls` 与 raw socket 升级 |
| **Docker Compose** | 略知皮毛 | 在 P4（Day 9）集中补齐：`internal: true`、固定子网/IPv4、`network_mode: service:server`、`cap_add`、`volumes` vs `COPY` |
| **TCP / Socket** | 零基础 | **重点打地基！** Day 1–2 专门安排从 IP/端口、三次握手、字节流（无消息边界）、粘包/半包、`FIN` vs `RST` 到阻塞/非阻塞 I/O 的入门与最小实验 |
| **网络安全 & FTP** | 正在学习中 | 围绕“协议固有缺陷 vs 实现 bug vs 附加防护”三层框架展开，把每个实验都落到可复现的证据（pcap / JSONL / SHA-256）上 |

### 与旧版草稿计划的勘误（对齐完成版 `ftp-sec-lab`）

旧版计划基于早期草稿撰写，以下差异已在本版统一修正：
1. **模块路径已对齐完成版**：服务端主入口为 `server/server.py`（非 `ftp_server.py`），数据通道模块为 `server/data_connection.py`（非 `data_channel.py`），完整目录见第 2 节。
2. **已知工程 bug 转为验收标准**：`PASS` 日志脱敏、symlink 越界、悬空链接 `LIST`、`STOR` 原子替换、`PORT` 八位组校验、`_reset_data` 等在完成版 `ftp-sec-lab` 中已修复。你在复现时把它们当作 **TDD 回归检查点**，亲自先写出“能暴露问题的测试”，再实现修复。
3. **补入真实联调踩坑（很有科研与工程价值）**：将 I3b（数据通道 TLS `PBSZ 0` / `PROT P`）纳入 Day 14 进阶内容，并重点追踪两个真实兼容性现象（`StreamReader` 预读提前 `ClientHello`、`lftp` 小文件无 `close_notify` 与 TLS 1.3 ticket 竞态）。

---

## 1. 总完成标准（Definition of Done）

15 天后，你应该能脱稿做到：

1. **讲清底层网络与协议**：画出 TCP 三次握手与四次挥手简图；解释为什么 TCP 是字节流而非消息队列；独立画出 FTP 控制连接、数据连接、`PASV`、`PORT` 时序图，并说明 `220 / 331 / 230 / 150 / 226 / 421 / 425 / 426 / 501 / 502 / 503 / 530 / 534 / 550 / 552` 的语义。
2. **讲清三类安全属性**（对应 RQ1–RQ3）：
   * **协议规范固有局限**（研究主体）：明文双通道、无强制限速/锁定、`PORT` 任意第三方目标、双通道身份解耦。
   * **工程实现缺陷**（必须防住）：`CRLF` 分帧/超长行、路径穿越/symlink 逃逸、异常传输破坏旧文件、日志泄露口令、资源泄漏。
   * **附加防护与代价**：I1/I2/I3a/I3b 挡住了什么、引入多少延迟/吞吐开销、破坏了哪些兼容性、还剩哪些残余风险。
3. **工程交付完整可测**：`my-ftp-sec-lab` 中的 baseline 服务端/客户端、单元测试、Docker 隔离实验床、E1–E3 脚本、v2（至少 I1 + I2 + I3a，争取 I3b）均可运行且结果可复现。
4. **证据严谨诚实**：每个安全结论都附有 pcap / JSONL / 测试输出 / SHA-256 证据；未完成项（如 E4/E5/I4/I5、`curl` 主动模式 FTPS 限制等）如实标注，绝不夸大。
5. **具备科研延展起点**：完成一页导师汇报与实验分析，并选定 1 个后续可深入的研究问题。

---

## 2. 参考仓库模块地图（复现蓝图）

复现时遵循 `ftp-sec-lab` 的模块解耦原则（NFR-6），让 baseline 平滑演进到 v2，不把逻辑全堆进一个文件：

```text
my-ftp-sec-lab/
├── config/
│   └── server.example.json       # 端口、资源上限、TLS 开关、虚构测试账号（禁硬编码凭据）
├── server/
│   ├── protocol.py               # RFC 959 应答码常量与 reply() 格式化
│   ├── config.py                 # ServerConfig / TlsConfig 与 load_config()
│   ├── users.py                  # User 数据结构与根目录初始化
│   ├── command_parser.py         # 严格 CRLF 分帧、超长行有界丢弃、半包/粘包缓冲、空闲超时
│   ├── filesystem.py             # 根目录沙箱（Path.resolve() 先于 containment 检查）
│   ├── data_connection.py        # PORT 参数解析/PASV 回复、raw-socket 监听与连接、数据通道 TLS
│   ├── security.py               # SecurityPolicy（baseline）与 V2Policy（I1/I2）+ SSLContext 构建
│   ├── command_handler.py        # RFC 959 命令分发（状态机门禁，无 baseline/v2 硬编码分支）
│   ├── session.py                # ClientSession：状态机、日志脱敏、PASV/PORT 生命周期、主循环
│   └── server.py                 # asyncio 启动入口、logger、策略装配、CLI
├── client/
│   ├── connection.py             # 同步 socket：多行应答、PASV/PORT、AUTH TLS / PBSZ / PROT
│   ├── commands.py               # 高层 FTPClient（get/put/ls/cd/pwd，二进制 SHA-256 一致）
│   └── cli.py                    # 交互/管道脚本 CLI（供 E1 与日常调试使用）
├── attacks/
│   ├── lab_guard.py              # 目标白名单护栏（172.28.0.0/24 + 127.0.0.0/8，仅 IP 字面量）
│   ├── e1_sniff/                 # capture.sh（tcpdump）+ analyze.py（tshark 还原凭据与文件）
│   ├── e2_bruteforce/            # wordlist.txt（200 条）+ bruteforce.py（速率/421 统计）
│   ├── e3_bounce/                # bounce.py（PORT 滥用与端口扫描 Oracle）
│   ├── e4_hijack/README.md       # 选做设计说明（PASV 数据连接劫持 / I4）
│   └── e5_fuzz/README.md         # 选做设计说明（协议健壮性与 Fuzzing）
├── lab/
│   ├── docker-compose.yml        # 5 容器，internal: true，固定 IP（.10/.20/.21/.30）
│   ├── Dockerfile.{server,client,attacker,victim,tap}
│   ├── victim_echo_server.py     # 仅允许 172.28.0.10 的第三方靶机（9999/10000 开，9998 关）
│   └── sample/greeting.txt       # E1 非敏感样例文件（29 B）
├── scripts/
│   ├── benchmark.py              # 登录延迟 + 1KB/1MB/100MB 吞吐与 SHA-256 校验
│   └── report.py                 # 仅从 results/ 聚合生成 report.md（不编造缺失数字）
├── tests/
│   ├── conftest.py               # 进程内 asyncio server、临时目录、日志捕获、测试自签证书夹具
│   ├── test_authentication.py    # 认证状态机、I2 锁定、TLS 登录/PBSZ/PROT
│   ├── test_commands.py          # 命令集、应答码、并发会话隔离、日志结构
│   ├── test_file_transfer.py     # PASV/PORT、SHA-256、上传上限、原子 STOR、数据 TLS
│   ├── test_filesystem_security.py # ../、绝对路径、symlink 逃逸、坏链接、双用户隔离
│   ├── test_protocol_errors.py   # 超长行、裸 LF、半包/粘包、RST、超时、并发畸形客户端
│   └── test_interop.py           # ftplib / lftp / curl 主动+被动互操作（需 FTP_HOST）
├── docs/
│   ├── threat_model.md           # 资产、A1–A4 威胁模型、信任假设、三类属性分离
│   ├── architecture.md           # 拓扑、模块依赖、状态机、双通道与 TLS 时序
│   ├── security_analysis.md      # E1–E3 实测、性能/兼容性对比、FTPS 差异与残余风险
│   └── advisor_brief.md          # 一页式导师汇报材料
├── results/                      # 实验产物（pcap、JSON/JSONL、report.md；按需 .gitignore）
├── Makefile                      # lab-up / lab-down / test / exp-baseline / exp-v2 / exp-all / report
└── requirements.txt
```

**实验床固定 IP 约定**（用于主动模式 `PORT` 确定性回连）：
* `server`: `172.28.0.10:2121`
* `client`: `172.28.0.20`
* `attacker`: `172.28.0.21`
* `victim`: `172.28.0.30`（`9999`、`10000` 监听且只允许 `.10`；`9998` 关闭）
* `tap`: `network_mode: "service:server"`（共享服务端网络命名空间，用 `tcpdump` 抓单播流量）

---

## 3. 六阶段总览（15 天，每天约 3 小时）

| 阶段 | 天数 | 主题 | 里程碑 |
| --- | --- | --- | --- |
| **P1 底层地基** | Day 1–2 | TCP/Socket 零基础入门、RFC 959/2577、威胁模型 | Git 初始化；跑通最小 TCP Echo；画出拓扑与 3 张时序图；写 `docs/threat_model.md` |
| **P2 Baseline 服务端** | Day 3–6 | `asyncio`、CRLF 分帧、状态机、沙箱、双通道、原子传输、日志脱敏 | 完成 `config/` + `server/`（baseline 模式）+ 除 interop 外的 5 个测试文件全绿 |
| **P3 自研客户端与互操作** | Day 7–8 | 同步 `socket`、多行应答解析、高层封装、`ftplib`/`lftp`/`curl` | 完成 `client/`（CLI + 可复用库）；本机验证 `ftplib` 等主动/被动传输 SHA-256 一致 |
| **P4 隔离实验床与 E1–E3** | Day 9–11 | Docker Compose 网络隔离、`tap` 抓包、`lab_guard`、E1–E3 | 5 容器一键启动；完成 baseline 下 E1/E2/E3 证据包与 `interop_baseline` |
| **P5 v2 防护与量化对比** | Day 12–14 | I1、I2、RFC 4217（I3a 必做，I3b 进阶）、性能基准 | 实现 `V2Policy` + TLS；重跑 E1–E3；产出 `benchmark`、`report.md` 与 `interop_v2` |
| **P6 科研总结与汇报** | Day 15 | 严谨结论、FTPS vs SFTP、残余风险、后续研究方向 | 完成 `architecture.md`、`security_analysis.md`、`advisor_brief.md` 与端到端复现验收 |

---

## 4. 15 天逐日详细计划（每天 ≈ 3 小时）

> 每天的参考时间分配：**概念学习 60 min → 设计与编码/实验 90 min → 测试/自检/Git 提交 30 min**。  
> **规则**：某天遇到网络基础卡壳时，宁可多花半天弄懂底层原理，也不要带着模糊概念往下写。

---

### P1：TCP/Socket 零基础地基、FTP 规范与威胁模型

#### Day 1：从零理解 TCP 与 Socket + 仓库初始化
* **学习（90 min，重点打地基）**
  * 阅读 [Beej's Guide to Network Programming](https://beej.us/guide/bgnet/html/) 的 *What is a socket?* / *Stream Sockets*，以及 [Python Socket HOWTO](https://docs.python.org/3/howto/sockets.html)。
  * 必须弄懂 7 个概念：
    1. **IP + 端口**：IP 找机器，端口找进程（类比大楼地址 + 房间号）。
    2. **TCP 三次握手**：`SYN` → `SYN-ACK` → `ACK`；客户端与服务端角色（谁 `listen`/`accept`，谁 `connect`）。
    3. **字节流没有消息边界**：一次 `send(b"USER alice\r\n")` 可能被 `recv()` 拆成两半（**半包**），也可能和下一条命令拼在一起（**粘包**）。应用层必须自己规定分隔符（FTP 用 `\r\n`）。
    4. **连接关闭方式**：正常关闭（`close()` → `FIN`，对方 `recv()` 读到 `b""` 即 **EOF**）vs 异常重置（**RST**，对方收到 `ConnectionResetError`）。
    5. **阻塞与超时**：默认 `recv()` 会一直等；网络程序必须设 `timeout`。
    6. **回环地址 `127.0.0.1` vs `0.0.0.0`**：监听 `0.0.0.0` 表示接收本机所有网卡连接。
    7. **为什么普通 Docker bridge 容器抓不到别人流量**：二层交换机按 MAC 单播转发，`tap` 必须共享 `server` 的网络命名空间才能看到进出 `server` 的包。
* **动手（60 min）**
  * 在 `my-ftp-sec-lab` 执行 `git init`，创建目录骨架（先空目录/必要 `__init__.py`）和 `.gitignore`（忽略 `results/*.pcap`、`results/*.jsonl`、`__pycache__/`、`.pytest_cache/` 等），完成第一次提交。
  * 在 `scratch/`（不提交进仓库）用纯 `socket` 写一个 30 行的 Echo Server 和 Echo Client，亲自试试把 `send(b"hello\r\n")` 拆成两次 `send(b"hel")` + `send(b"lo\r\n")`，观察服务端 `recv()` 的输出。
* **自检与产出（30 min）**
  * 用自己的话整理一页「TCP/Socket 速查笔记」和「5 容器网络拓扑草图」（标出控制连接 `2121` 与临时数据端口）。
  * **Git**：`chore: initialize repository layout and gitignore`

#### Day 2：FTP 协议（RFC 959）、安全背景（RFC 2577）与威胁模型
* **学习（75 min）**
  * 精读 [RFC 959](https://www.rfc-editor.org/rfc/rfc959.html) 关键段落：FTP Model（PI 控制进程 / DTP 数据进程）、Data Connection、Commands & Replies（尤其是三位应答码分类 `1xx/2xx/3xx/4xx/5xx` 和多行应答 `220-` / `220 `）、`PORT` / `PASV` 格式 `(h1,h2,h3,h4,p1,p2)`（端口 = `p1 * 256 + p2`）。
  * 精读 [RFC 2577](https://www.rfc-editor.org/rfc/rfc2577.html)：Bounce Attack、Password Guessing、Privacy 问题与缓解建议。**科研严谨点**：RFC 2577 是 *Informational* 文档，不是 RFC 959 的强制条款——这正是 E2/E3 属于“协议固有缺口”的论据。
* **动手（75 min）**
  * 手画 3 张消息时序图（建议用 Mermaid 放进 `docs/`）：
    1. `USER` → `331` → `PASS` → `230`（及失败 `530`、乱序 `503`）。
    2. `PASV` → `227` → 数据连接建立 → `LIST` → `150` → 数据传输 → `EOF` → `226`。
    3. `PORT` → `200` → `LIST` → Server 主动连回 Client → `150` → 数据传输 → `226`。
  * 编写初版 `docs/threat_model.md`：资产、攻击者 A1–A4、信任假设、排除范围、**三类安全属性分离**、RQ1–RQ3。
* **自检与产出（30 min）**
  * 整理常用应答码速查表（`150/200/214/215/220/221/226/227/230/234/250/257/331/421/425/426/500/501/502/503/504/530/534/550/552`）。
  * **导师提问自测**：为什么 FTP 当年要拆双通道？`PASV` 和 `PORT` 在防火墙后面各自会遇到什么问题？
  * **Git**：`docs: add initial threat model and FTP sequence diagrams`

---

### P2：Baseline 服务端（纯标准库 `asyncio`，TDD 思维）

> **重要**：P2 阶段先**不要**实现 TLS 或 v2 防护，只把 baseline 协议逻辑、状态机和工程防护做扎实。每个安全检查点都建议先在 `tests/` 写一个会失败的测试，再写实现让它变绿。

#### Day 3：`asyncio` 入门 + 配置/协议常量 + `command_parser.py`
* **学习（60 min）**
  * 阅读 [asyncio Streams](https://docs.python.org/3/library/asyncio-stream.html) 与 [asyncio Tasks](https://docs.python.org/3/library/asyncio-task.html)。
  * 搞懂：事件循环为什么用“单线程并发”？`async def` / `await` 的让出点在哪里？`StreamReader.read(4096)`、`StreamWriter.write()` + `await writer.drain()`（背压刷新）、`asyncio.wait_for()` 超时、`CancelledError` 不能随便 `except Exception` 吞掉。
* **动手（90 min）**
  * 编写 `config/server.example.json`、`server/protocol.py`、`server/users.py`、`server/config.py`（用 dataclass + `load_config()`，禁止硬编码账号）。
  * 编写 `server/command_parser.py`：
    * 实现 `CommandLineReader.read_line()`，区分 6 种返回值：`line`、`bare_lf`、`too_long`、`too_long_close`（>1 MB 无换行）、`timeout`、`eof`。
    * 实现 `parse_command(text)`：`CMD arg...` 拆分为 `(CMD大写, arg)`。
    * **关键边界**：为什么不直接用 `reader.readline()`？（思考：如何同时精确区分 `\r\n` vs 裸 `\n`、并在超过 `max_line_bytes` 时有界丢弃到行尾而不把内存打爆？）
* **测试与自检（30 min）**
  * 用 pytest 测半包分片（逐字节喂）、粘包（一次喂两条命令）、裸 `\n`、超长行恢复、超长无换行关闭、空闲超时。
  * **Git**：`feat(server): add config, protocol constants, and CRLF command parser`

#### Day 4：文件系统沙箱 `filesystem.py` + 认证状态机与日志脱敏
* **学习（45 min）**
  * 阅读 [pathlib 文档](https://docs.python.org/3/library/pathlib.html)（重点：`Path.resolve()` 与 `Path.parents` / `relative_to()`）与 [Python Logging HOWTO](https://docs.python.org/3/howto/logging.html)。
  * 辨析：`os.path.normpath()` **只做字符串拼接折叠，不解析 symlink**；真正的根目录逃逸防护必须在 `resolve()` 解析符号链接后再检查 `target == root or root in target.parents`。
  * 了解 **TOCTOU 竞态**限制：先检查路径再 `open()`，若有人并发替换目录中的 symlink 仍有理论竞态（写进你的安全笔记，后续文档里诚实说明）。
* **动手（105 min）**
  * 编写 `server/filesystem.py`：`resolve_path(user_root, cwd, arg)`、`virtual_cwd()`、`parent_virtual()`。注意支持两种绝对路径形式（真实根内路径与 FTP 虚拟路径 `/`）。
  * 编写 `server/security.py` 的 **baseline 基类** `SecurityPolicy`（接口预先留好：`validate_port_target`、`validate_pasv_peer`、`check_login_allowed`、`record_login_attempt`，baseline 全部放行）。
  * 编写 `server/session.py` 骨架 + 状态机（`UNAUTHENTICATED` → `USER_PROVIDED` → `AUTHENTICATED`）：
    * 严格实现 JSON Lines 结构化审计日志（`ts`/`session_id`/`peer_ip`/`peer_port`/`dir`/`command`/`arg`/`line`/`code`）。
    * **`PASS` 脱敏验收点**：写入日志前必须把口令替换为 `***`（无论是正确密码还是错误密码）。
  * 编写 `server/command_handler.py` 的基础命令：`USER`/`PASS`（使用 `hmac.compare_digest` 比较口令防时序侧信道习惯）、`QUIT`/`SYST`/`NOOP`/`HELP`/`TYPE`/`PWD`/`CWD`/`CDUP`；未登录前仅放行 `PRE_AUTH_COMMANDS`，未知命令统一 `502`（含 `EPSV`/`FEAT`）。
* **测试与自检（30 min）**
  * 编写 `tests/test_filesystem_security.py`：正常文件、`../` 穿越、绝对路径越界、指向根外的 symlink、broken symlink、双用户（`alice` vs `bob`）目录隔离。
  * **Git**：`feat(server): add sandbox filesystem, session FSM, and redacted logging`

#### Day 5：双通道核心 `data_connection.py` + `PASV`/`PORT` 生命周期
* **学习（45 min）**
  * 理解 `socket` 监听与连接的生命周期：为什么 `PASV` 要使用 `bind((bind_ip, 0))` 拿 OS 分配的临时端口？`SO_REUSEADDR` 的作用是什么？为什么 `PASV` 监听应该是一次性（accept 一次就关闭 listen socket）？
  * 复习 `PORT h1,h2,h3,h4,p1,p2`：校验恰好 6 个字段、全为整数且都在 `0..255` 内，否则**立即返回 `501`**，不要等 `LIST` 才崩。
* **动手（105 min）**
  * 编写 `server/data_connection.py`（**baseline 阶段先做明文，同时采用 raw socket + `PendingDataConnection` 架构**，这样 Day 13–14 升级 TLS 时无需推倒重写！导师会跟你细讲原因）。
  * 在 `server/session.py` 实现统一的 `_reset_data()`：在新建 `PASV`、切换 `PORT`、传输成功/失败、超时、会话退出 `finally` 中，确保旧 listener、accept future、未消费 socket 和 writer 全部释放。
  * 编写 `server/server.py` 入口：`build_logger()`、`start_ftp_server()`（注意 `limit=config.max_command_line + 2`）、单会话异常隔离（绝不拖垮整个进程）。
* **测试与自检（30 min）**
  * 手工验证或写测试：连续两次 `PASV`、先 `PASV` 再切 `PORT`、`PASV` 等待超时后重试、`PORT` 八位组越界（如 `256`、`-1`、5 个字段）。
  * **Git**：`feat(server): implement PASV/PORT raw-socket data channel and server entrypoint`

#### Day 6：`LIST`/`NLST`/`RETR`/`STOR` 原子传输与 TDD 回归全绿
* **学习（30 min）**
  * 理解**原子文件替换**：上传直接写目标文件，中途断连会把旧文件破坏成“半个新文件”；正确做法是写到**同目录**临时文件 `.{name}.part-{rand}`，仅在干净 EOF 且未超 `max_upload_bytes` 时调用 `os.replace(tmp, target)`，`finally` 中清理失败残留。
  * 明确 **0 字节文件语义**：TCP 干净 EOF 且读到 0 字节可以是合法空文件上传，不要与传输错误混为一谈。
* **动手（90 min）**
  * 在 `server/command_handler.py` 实现 `LIST` / `NLST` / `RETR` / `STOR`：
    * `LIST` 遇悬空 symlink（`os.stat()` 抛 `OSError`）跳过，不崩溃。
    * `STOR` 先校验目标不是目录、父目录存在，再开数据连接发 `150`；捕获数据超时、连接重置、写盘失败、超限（`552`），`finally` 必关数据连接并清理临时文件。
    * 统一顺序：获取待用数据连接 → 发 `150` → 传输 → 关数据连接 → 发 `226`（失败发 `425`/`426`/`552`）。
* **测试与验收（60 min，对照完成版测试清单）**
  * 搭建 `tests/conftest.py`（进程内启动 `start_ftp_server`，绑定随机端口 `0`，临时用户根目录 + 日志捕获）。
  * 补齐 5 个本地测试文件并全部跑通：`test_authentication.py`、`test_commands.py`、`test_file_transfer.py`、`test_filesystem_security.py`、`test_protocol_errors.py`（暂不含 v2/TLS 用例）。
  * **重点验证**：`PASS` 明文绝不出现在日志里；并发多会话互不干扰；半包/粘包/超长行/RST/并发畸形客户端都不会拖垮服务端。
  * **Git**：`feat(server): add LIST/RETR/STOR with atomic upload and regression tests`

---

### P3：自研客户端与标准互操作

#### Day 7：编写同步 `socket` 客户端库 `client/`
* **学习（30 min）**
  * 理解为什么自研客户端选用同步 `socket` 而非 `asyncio`：代码直白、易于 CLI 交互，也方便 E2/E3 攻击脚本按“一次尝试 → 读应答 → 判断”的线性逻辑直接复用。
  * 学会解析 FTP **多行应答**（RFC 959 §4.2）：以 `XYZ-` 开头表示未完，直到以 `XYZ `（空格）或单独 `XYZ` 开头的那一行才结束。
* **动手（120 min）**
  * 编写 `client/connection.py`：`FTPReply`、`FTPError`、`DataChannel`（先支持明文 PASV/PORT，预留 `tls` 参数位）、`FTPConnection`（`connect`、`read_reply`、`send_command`、`expect`、`prepare_data`）。
  * 编写 `client/commands.py`：`FTPClient` 高层封装（`login`/`pwd`/`cwd`/`list`/`nlst`/`get`/`put`/`quit`，`get`/`put` 使用 `TYPE I` 并返回字节数）。
  * 编写 `client/cli.py`：支持交互模式与管道脚本模式（非 TTY 时任一命令失败退出码为 `1`，方便后续 Makefile 自动化）。
* **测试与自检（30 min）**
  * 写 `tests/test_client.py` 测试单行/多行应答、PASV 正则解析、PASV/PORT 往返上传下载 SHA-256 一致。
  * **Git**：`feat(client): add sync FTP client library and CLI`

#### Day 8：标准客户端互操作自测（本机预演）
* **学习（30 min）**
  * 了解 `ftplib`、`lftp`、`curl` 在连接 FTP 时默认会试探 `EPSV` / `FEAT` / `TYPE A` 等命令，观察抓包或服务端日志里它们到底发了什么。
* **动手（90 min）**
  * 编写 `tests/test_interop.py`（通过环境变量 `FTP_HOST`、`FTP_POLICY` 控制，未设置时自动 skip，避免影响离线单测）。
  * 用你自己的 `server` 在本机 `127.0.0.1` 上分别测 `ftplib`（以及宿主机若已装 `lftp`/`curl`）在 **PASV** 和 **PORT** 两种模式下的登录、列目录、上传、下载和 SHA-256 一致性。
* **复盘（60 min）**
  * **阶段回顾 1（P1–P3）**：打开参考库 `ftp-sec-lab/server/`，逐文件对比你的实现。记录 3 条“参考库处理得更细的地方”和 3 条“你理解更透彻的设计点”。
  * **Git**：`test(interop): add ftplib/lftp/curl interoperability test suite`

---

### P4：Docker 隔离实验床与 baseline 安全实验（E1–E3）

#### Day 9：Docker Compose 5 容器隔离网络与 `lab_guard.py`
* **学习（60 min，补齐 Docker Compose）**
  * 阅读 [Docker Compose Networking](https://docs.docker.com/compose/how-tos/networking/) 与 [Compose networks reference](https://docs.docker.com/reference/compose-file/networks/)。
  * 弄懂 4 个关键点：
    1. `internal: true`：没有默认外网网关、外部无法路由进容器；但**宿主机 Docker 管理面与挂载卷仍是信任边界的一部分**（写报告时不要夸大成“绝对隔离”）。
    2. `ipv4_address` 固定内网 IP：让 `PORT` 回连地址确定可控。
    3. `network_mode: "service:server"`：`tap` 容器直接共享 `server` 的网卡与回环空间，需要 `cap_add: [NET_ADMIN, NET_RAW]` 才能 `tcpdump`。
    4. 共享卷 `../results:/app/results` vs 只读挂载 `:ro`（最小权限原则）。
* **动手（90 min）**
  * 编写 `attacks/lab_guard.py`：硬编码允许 `172.28.0.0/24` 与 `127.0.0.0/8`，**只接受 IP 字面量**（拒绝主机名，防 DNS rebinding TOCTOU 绕过）。
  * 编写 `lab/victim_echo_server.py`（监听 `9999,10000`，仅允许来自 `172.28.0.10` 的连接并记录 JSONL，`9998` 故意不监听）。
  * 编写 `lab/Dockerfile.{server,client,attacker,victim,tap}`、`lab/sample/greeting.txt`（虚构非敏感 29 B 文本）和 `lab/docker-compose.yml`（不向宿主机 `ports:` 映射任何业务端口）。
  * 编写 `Makefile` 基础目标：`build`、`lab-up`（轮询等待 server `2121` 和 victim `9999` 就绪）、`lab-down`、`logs`、`test`、`test-interop`。
* **自检（30 min）**
  * 跑 `make lab-up`；验证容器无法访问外网；验证 `lab_guard` 会拒绝 `8.8.8.8` 和 `example.com`。
  * **Git**：`chore(lab): add isolated 5-container Docker Compose lab and lab_guard`

#### Day 10：E1 明文窃听实验（抓包 + `tshark` 自动化还原）
* **学习（45 min）**
  * 阅读 [Wireshark Display Filters](https://www.wireshark.org/docs/wsug_html_chunked/) 与 [tshark manual](https://www.wireshark.org/docs/man-pages/tshark.html) 基础。
  * 重点理解：因为我们用非标准端口 `2121`，`tshark` 需要 `-d tcp.port==2121,ftp`（Decode As）才能把它按 FTP 解码；以及如何用 `tcp.stream` 重组数据流字节。
* **动手（105 min）**
  * 编写 `attacks/e1_sniff/capture.sh`（在 `tap` 内用 `tcpdump` 抓 `2121` 和临时数据端口）与 `analyze.py`（解析 `USER`/`PASS`、重组数据流、计算 SHA-256 与样例比对，输出 `results/e1_baseline.json`）。
  * 在 `Makefile` 添加自动化 `exp-e1`（等待 pcap 文件头出现再发流量，发完等 `tcpdump` 排空缓冲再 `pkill -INT -x tcpdump`——**绝不能让自动化流程卡在手动 Ctrl+C**）。
  * 执行 `FTP_POLICY=baseline make exp-e1`，再用 Wireshark 或 `tshark` 亲自看一眼抓到的包。
* **验收（30 min）**
  * 确认仅凭 `results/e1_baseline.pcap` 就能 100% 还原账号、口令与 `greeting.txt`（SHA-256 一致）。
  * **Git**：`feat(attacks): add automated E1 plaintext sniffing experiment`

#### Day 11：E2 暴力破解 + E3 FTP Bounce 实验（Baseline 证据收口）
* **学习（30 min）**
  * 设计对照实验的变量控制意识：
    * E2 要记录尝试次数、总耗时、速率（次/秒）、命中时间、应答码直方图、`blocked_421` 计数。**注意日志卫生**：不要把无意义的真实敏感信息写进长期共享文件（此处只用合成弱口令字典）。
    * E3 要区分“某一次偶然连上了”与“协议允许服务器作为第三方跳板 + `150/226` vs `425` 构成稳定端口扫描 Oracle”。
* **动手（120 min）**
  * 编写 `attacks/e2_bruteforce/wordlist.txt`（200 条确定性合成弱口令，把 `lab-secret-1` 放在第 120 行）与 `bruteforce.py`（调用 `lab_guard`、强制 `--max-attempts` 与 `--max-seconds` 上限、复用 `FTPConnection`）。
  * 编写 `attacks/e3_bounce/bounce.py`（调用 `lab_guard`、向 `victim` 开放 `9999` 和关闭 `9998` 分别发 `PORT` + `LIST`、记录应答码；若遇 `421` 可解析 `retry in Ns` 等待重试，以在 v2 下隔离 I2 对 I1 实验的干扰）。
  * 在 `Makefile` 加入 `exp-e2`、`exp-e3`、`exp-baseline`。跑通 `make exp-baseline`（含 baseline 互操作 `ftplib`/`lftp`/`curl`）。
* **验收（30 min）**
  * 核对三份证据齐备：`e1_baseline.pcap/.json`、`e2_baseline.json/.jsonl`、`e3_baseline.json` + `e3_baseline_victim.jsonl`（确认里面记录的源 IP 是 `172.28.0.10` 而非 attacker `172.28.0.21`）。
  * **Git**：`feat(attacks): add E2 brute-force and E3 FTP bounce experiments`

---

### P5：v2 安全改进原型（I1 / I2 / I3a / I3b）与量化对比

#### Day 12：实现 I1（Bounce 防护）与 I2（指数退避锁定）
* **学习（30 min）**
  * 重温 [RFC 2577](https://www.rfc-editor.org/rfc/rfc2577.html) 缓解措施；思考代价：
    * I1 破坏了原生第三方传输（FTP 代理/站点对传），复杂 NAT 下可能受阻。
    * I2 `(IP, 账号)` 锁定可能被恶意用来制造针对某个账号的临时 DoS，也挡不住多源分布式爆破。
* **动手（105 min）**
  * 在 `server/security.py` 实现 `V2Policy(SecurityPolicy)`：
    * **I1**：`validate_port_target()` 强制目标 IP == 控制连接对端 IP 且端口 `>= 1024`；`validate_pasv_peer()` 强制 `PASV` 数据连接对端 IP == 控制连接对端 IP（异源连接直接 close 并继续等合法连接）。
    * **I2**：维护 `(peer_ip, username) -> {failures, locked_until}`，失败按 `min(2.0 * 2^(failures-1), 120.0)` 秒退避，锁定期返回 `421 too many attempts, retry in Ns`，成功登录清零。**注入可测试的 `clock` 参数**，让单测不用真 `sleep()`！
  * 更新 `server/server.py` 与 `config.py` 的策略装配逻辑（`--policy v2`）。
* **测试与验证（45 min）**
  * 补齐 I1/I2 单元测试（用假时钟秒测退避翻倍、上限 120s、解锁、成功清零）。
  * 在隔离网络分别跑 `FTP_POLICY=v2 make exp-e2` 和 `exp-e3`，对比 baseline 前后变化。
  * **Git**：`feat(v2): implement I1 PORT/PASV peer check and I2 backoff lockout`

#### Day 13：实现 I3a（控制通道显式 TLS：`AUTH TLS`）
* **学习（60 min）**
  * 精读 [RFC 4217](https://www.rfc-editor.org/rfc/rfc4217.html) 的控制通道协商流程（`AUTH TLS` → `234` → TLS 握手 → 重新 `USER/PASS`）；必要时查阅 [RFC 2228](https://www.rfc-editor.org/rfc/rfc2228.html)。
  * 阅读 Python [ssl 模块](https://docs.python.org/3/library/ssl.html) 与 [asyncio Event Loop — `start_tls()`](https://docs.python.org/3/library/asyncio-eventloop.html#tls-upgrade)。
  * **安全重点**：
    * 切勿自写密码学算法；使用系统 OpenSSL / Python `ssl`。
    * **防降级/流水线注入**：`AUTH TLS` 升级前检查 `parser` 和 `StreamReader._buffer` 是否已有残留明文数据；若有则 fail-closed 拒绝并关闭会话！
    * 理解实验用自签证书（`openssl` 生成，带 SAN `IP:172.28.0.10`）与生产 PKI 的区别；在报告里如实写出 `--insecure` 的适用边界。
* **动手（90 min）**
  * 在 `server/security.py` 实现 `build_ssl_context()`，在 `server/command_handler.py` 实现 `cmd_AUTH`（支持 `TLS`/`SSL` 别名）、`cmd_PBSZ`（仅允许 `0`）、`cmd_PROT`（先登记 `P`/`C` 状态，数据 TLS 升级留到 Day 14）。
  * 支持配置开关 `require_tls_for_login` / `require_prot_p`（lab 默认 `false`，以保持 E2/E3 能独立测 I2/I1；单测中验证开启时返回 `534`）。
  * 在 `client/connection.py` 实现 `start_tls()` 与 `set_protection()`。
  * 更新 `lab/Dockerfile.server` 构建期生成测试自签证书 `/certs/server.crt|key`。
* **测试与自检（30 min）**
  * 单测验证：baseline 下 `AUTH TLS` 返回 `502`；v2 下 `234` 后成功升级 TLS；流水线注入被拒；开启 `require_tls_for_login` 后明文 `USER/PASS` 返回 `534`。
  * 跑一次仅开启 I3a（未 `PROT P`）的 E1 抓包，**亲眼观察**：控制通道里的密码已经看不见了，但**文件内容依然是明文**！这就是引入 I3b 的直接动机。
  * **Git**：`feat(v2): implement I3a explicit control-channel AUTH TLS`

#### Day 14：I3b（数据通道 TLS `PROT P`）+ 性能基准 `benchmark.py`
* **学习与踩坑复盘（45 min，非常精彩的工程+科研素材）**
  * 牢记 **RFC 4217 §7 铁律**：无论 TCP 握手谁发起（`PASV` 还是 `PORT`），**FTP Client 永远是 TLS client，FTP Server 永远是 TLS server**。
  * 思考并在代码中体验参考库遇到的两个真实问题：
    1. **提前 `ClientHello` 丢失**：如果用 `asyncio.start_server` 提前创建了 `StreamReader`，`curl`/`lftp` 在发 `RETR/STOR` 前就发来的 TLS `ClientHello` 会被预读吞进 `_buffer`，后续 `start_tls()` 会卡死超时！解决方案：保持 raw socket + `loop.connect_accepted_socket(..., ssl=ctx)`（这正是 Day 5 预留 `PendingDataConnection` 的原因）。
    2. **`lftp` 小文件上传无 `close_notify`**：TLS 1.3 的 post-handshake `NewSessionTicket` 可能和客户端 FIN 撞车成 RST，且 `StreamReader.read()` 会把存储的 `SSLEOFError` 抛在已解密缓冲字节之前！理解 `ctx.num_tickets = 0` + 严格区分“干净 FIN-without-close_notify”和“真实 TCP RST”的权衡。
* **动手（105 min）**
  * 完善 `server/data_connection.py` 与 `session.py` 的数据通道后台 TLS 握手、`command_handler.py` 的 `_is_tls_abrupt_eof` 与缓冲排空。
  * 完善 `client/connection.py` 的 `DataChannel` TLS 客户端握手线程（PASV）与 accept 后 wrap（PORT）。
  * 编写 `scripts/benchmark.py`（确定性伪随机文件 `random.Random(42)`，测 5 次登录延迟 + 1 KB / 1 MB / 100 MB 上传/下载耗时、MiB/s、SHA-256）与 `scripts/report.py`（只读 `results/` 聚合 Markdown 报告，缺文件写 `N/A` 不编造）。
* **验收（30 min）**
  * 运行 `make exp-v2`、`make bench-baseline`、`make bench-v2`、`make report`。
  * 预期对照现象：`ftplib` 双模式、`lftp` 双模式、`curl` PASSIVE 通过；记录 `curl` 主动模式 FTPS 的真实表现（客户端 accept 后若不发 ClientHello，服务端按 RFC 4217 超时回 `426`，诚实标记为客户端限制）。
  * **Git**：`feat(v2): add I3b data-channel TLS, benchmark, and report generator`

---

### P6：对比分析、科研提炼与导师汇报

#### Day 15：端到端复现、文档定稿与科研方向选择
* **端到端验证（45 min）**
  * 跑一遍 `make test` 与 `make exp-all`（或核对最新一轮产物），记录 Python、Docker、OpenSSL、`lftp`、`curl` 版本信息，确保任意人按 README 都能复现。
* **撰写三份核心文档（90 min）**
  * `docs/architecture.md`：更新最终架构、模块图、raw-socket TLS 升级原理与已知边界。
  * `docs/security_analysis.md`：用你**自己实测的数据**填表回答 RQ1 / RQ2 / RQ3：
    * Baseline vs v2 的 E1–E3 安全效果；
    * 登录延迟、1 KB（握手固定成本主导）vs 100 MB（加解密带宽开销主导）的性能变化；
    * 标准客户端兼容性矩阵与工程发现记录；
    * 与完整 RFC 4217（`FEAT`/`CCC`/`REIN`/Session Reuse/PKI）及 SFTP（单通道复用 SSH）的架构级差异。
  * `docs/advisor_brief.md`：一页式导师汇报（问题根源 → 实测证据 → 关键取舍与代价 → 残余风险 → 待导师决策的问题）。
  * 更新 `README.md`：严格分开“已实现 / 已测试 / 未实现”。
* **科研复盘与下一步规划（45 min）**
  * 结合 `results/report.md` 与参考库 [security_analysis.md](../ftp-sec-lab/docs/security_analysis.md) 核对差异，选出 **1 个最感兴趣的科研延伸方向**与导师讨论：
    1. **攻击面扩展**：实现 E4（`PASV` 数据连接劫持竞争窗口测量）与 I4（一次性 token / 数据连接绑定原型）。
    2. **协议健壮性/模糊测试**：构建真正的 E5 Fuzzer（基于变异生成），对比不同 FTP 实现的解析差异。
    3. **性能建模与优化**：系统测量 TLS 1.2 vs 1.3、TLS Session Resumption 对双通道小文件吞吐的影响。
    4. **横向架构对照**：在同一实验床引入真实开源 FTPS（如 vsftpd/pyftpdlib）与 SFTP 做定量对比。
  * **Git**：`docs: finalize architecture, security analysis, and advisor brief`

---

## 5. 每个实验的统一记录模板

每次运行 E1–E3 或 v2 对照时，按此 8 项记录（避免“只有截图没有结论”）：

1. **实验编号与版本**：baseline / v2、Git commit hash、环境版本。
2. **目标假设**：验证哪条协议设计局限或哪项防护机制。
3. **拓扑与前置条件**：容器 IP、账号、文件、策略开关（如 `require_tls_for_login`、`require_prot_p`）。
4. **确切命令与参数**：上限、超时、重复次数。
5. **观测指标**：应答码序列、尝试速率、连接源 IP、耗时、明文暴露量、SHA-256。
6. **原始证据路径**：pcap、JSON/JSONL、victim 日志、互操作输出。
7. **结论与限制**：证据**支持**什么、**不支持**什么、残余风险是什么。
8. **清理状态**：停止容器、保留证据、不遗留临时凭据或大文件。

---

## 6. 精选学习资料（按学习顺序）

### TCP/Socket 零基础必读（Day 1）
* [Beej's Guide to Network Programming](https://beej.us/guide/bgnet/html/)：公认最好的 Socket 零基础入门书，语言轻松且直击字节流本质（先看第 1、2、3、5 章即可）。
* [Python Socket HOWTO](https://docs.python.org/3/howto/sockets.html)：Python 视角讲 `connect`/`bind`/`listen`/`accept`/`send`/`recv` 与“为什么不能假设一次 `recv` 收到全部数据”。

### 协议与安全规范（Day 2、12–13）
* [RFC 959 — File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959.html)：FTP 模型、双通道、应答码、`PORT`/`PASV`、传输命令。
* [RFC 2577 — FTP Security Considerations](https://www.rfc-editor.org/rfc/rfc2577.html)：Bounce、爆破与隐私风险（注意其 Informational 定位）。
* [RFC 4217 — Securing FTP with TLS](https://www.rfc-editor.org/rfc/rfc4217.html)：`AUTH TLS`、`PBSZ 0`、`PROT P/C` 与数据连接 TLS 角色约定（§7）。
* [RFC 2228 — FTP Security Extensions](https://www.rfc-editor.org/rfc/rfc2228.html)：查阅 `AUTH`/`PBSZ`/`PROT` 的底层安全扩展框架。

### Python `asyncio`、TLS、文件系统、日志与测试
* [asyncio Streams](https://docs.python.org/3/library/asyncio-stream.html) & [asyncio Tasks](https://docs.python.org/3/library/asyncio-task.html)
* [Event Loop — TLS Upgrade (`start_tls`)](https://docs.python.org/3/library/asyncio-eventloop.html#tls-upgrade) & [ssl — TLS/SSL wrapper](https://docs.python.org/3/library/ssl.html)
* [pathlib](https://docs.python.org/3/library/pathlib.html)（重点：`resolve()`、`relative_to()`、`parents`）
* [Python Logging HOWTO](https://docs.python.org/3/howto/logging.html)
* [pytest Get Started](https://docs.pytest.org/en/stable/getting-started.html) & [pytest fixtures](https://docs.pytest.org/en/stable/how-to/fixtures.html)

### 容器与抓包分析
* [Docker Compose Networking](https://docs.docker.com/compose/how-tos/networking/) & [Compose network reference](https://docs.docker.com/reference/compose-file/networks/)
* [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/) & [tshark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

---

## 7. 进度追踪表（每完成一天一起勾选）

- [ ] **Day 1**：TCP/Socket 概念笔记 + Echo 小实验 + Git 初始化与目录骨架
- [ ] **Day 2**：3 张 FTP 时序图 + 应答码表 + `docs/threat_model.md` 初稿
- [ ] **Day 3**：`config/` + `protocol.py` + `users.py` + `command_parser.py` 及单测
- [ ] **Day 4**：`filesystem.py` + `security.py` (baseline) + `session.py` + 基础命令 + 日志脱敏验证
- [ ] **Day 5**：`data_connection.py`（raw socket）+ `_reset_data()` + `server.py`
- [ ] **Day 6**：`LIST`/`NLST`/`RETR`/`STOR` 原子传输 + 5 个本地测试文件全绿
- [ ] **Day 7**：`client/`（`connection.py` / `commands.py` / `cli.py`）及客户端测试
- [ ] **Day 8**：`test_interop.py` 本机预演 + P1–P3 与参考库对比复盘
- [ ] **Day 9**：`lab_guard.py` + `victim_echo_server.py` + 5 容器 `docker-compose.yml` + `Makefile`
- [ ] **Day 10**：E1 明文抓包与 `tshark` 自动还原（baseline 证据）
- [ ] **Day 11**：E2 爆破 + E3 Bounce + `exp-baseline` 完整证据包
- [ ] **Day 12**：v2 `V2Policy`（I1 + I2）+ 单元测试 + 重跑 E2/E3
- [ ] **Day 13**：v2 I3a（`AUTH TLS` + 流水线防护）+ 仅控制通道 TLS 的 E1 对照观察
- [ ] **Day 14**：v2 I3b（`PROT P` 数据通道 TLS）+ `benchmark.py` + `report.py` + `exp-v2`
- [ ] **Day 15**：端到端复现 + `architecture.md` / `security_analysis.md` / `advisor_brief.md` + 确定科研延展方向
