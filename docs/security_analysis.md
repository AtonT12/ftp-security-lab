# 安全实验分析与 v2 对比（Baseline vs v2）

本文件对应 RQ1–RQ3 与 `ftp_spec.md` 第 6、7、11 节，所有数字均来自 `results/` 下可复现产物；汇总表见 `results/report.md`。实验严格运行在 `internal: true` 的 `172.28.0.0/24` 隔离网络中。

## 1. 结论摘要

| 实验 | 缺陷设计根源（RQ1） | Baseline 实测 | v2 实测 | 改进与代价（RQ2/RQ3） |
| --- | --- | --- | --- | --- |
| E1 明文窃听 | RFC 959 无传输层加密；控制/数据双通道均明文 | 凭据 `alice / lab-secret-1` 完整还原；29 B 文件 SHA-256 完全一致 | 凭据 0、文件 0；仅见 `AUTH TLS` 明文，数据流 2550 B 为 TLS 密文无法还原 | I3a+I3b 显式 TLS 有效阻断；代价：登录均值 0.45→2.36 ms（+424.76%），1 KB 传输 ~1 ms→~46 ms，100 MB 吞吐下降 ~30–40% |
| E2 暴力破解 | RFC 959 未强制失败限速/锁定（RFC 2577 仅建议） | 120 次尝试命中弱口令，0.038 s，~3193 次/秒 | 200 次尝试全部失败：1 次 530 + 199 次 421 锁定，success=false | I2 按 (IP,账号) 指数退避/锁定有效；残余：多源分布式爆破、账号锁定 DoS |
| E3 FTP Bounce | `PORT` 允许任意第三方 IP/端口，服务器主动连接且不校验对端 | 9999 开放端口：PORT 200→LIST 150→226；9998 关闭端口：LIST 425；victim 记录到来自 **Server 172.28.0.10** 的连接（非 attacker .21） | PORT 501（目标 IP 不匹配）→ LIST 425；victim 无任何来自 server 的连接；bounce_success=false | I1 限制 IP 一致 + 端口 ≥1024 并校验 PASV 对端；代价：破坏 RFC 959 原生第三方传输能力 |

## 2. E1 控制与数据通道明文窃听

**步骤**：`tap` sidecar 在 server 网络命名空间运行 `tcpdump` 抓取 2121 + 1024–65535 端口；client 以 `login alice lab-secret-1`、PASV 模式 `get greeting.txt` 完成一次登录与下载；`analyze.py` 用 `tshark -d tcp.port==2121,ftp` 解码自定义端口并重组 TCP 数据流，与样例文件 SHA-256 比对。

**结果产物**：`results/e1_baseline.pcap` / `results/e1_baseline.json`；`results/e1_v2.pcap` / `results/e1_v2.json`。

| 指标 | baseline | v2（client 使用 `--tls --prot-p --insecure`） |
| --- | --- | --- |
| `control_commands_seen` | 6 | 1（仅 `AUTH TLS`） |
| `credentials_recovered` | **true**（`alice / lab-secret-1`） | **false**（`credentials: []`） |
| `file_recovered` | **true**（stream 1，29 B，SHA-256 `d487ca59…65914da` 匹配样例） | **false**（数据流 2550 B 为 TLS 密文，无匹配） |
| `data_streams.count` / `total_bytes` | 1 / 29 | 1 / 2550 |

**分析**：baseline 仅凭 pcap 即可 100% 还原登录口令与原始文件，满足 E1 成功判据。v2 控制通道经 `AUTH TLS`（234）后全程 TLS；客户端 `PBSZ 0` + `PROT P` 使数据通道同样 TLS。抓包中明文控制命令只剩协商阶段的 `AUTH TLS`，凭据、`TYPE/PASV/RETR` 及文件内容均不可还原。若 v2 仅启用 I3a 而客户端未请求 `PROT P`（`PROT C` 默认），数据文件仍明文——因此 I3b 是完整文件机密性的必要条件；配置 `tls.require_prot_p=true` 可在服务端强制。

**残余风险**：自签证书在 lab 中以 `--insecure` 验证关闭，真实部署需证书校验；未实现 RFC 4217 的 `CCC` 等降级命令（服务器直接不支持）；客户端若先明文 `USER/PASS` 且服务端未开启 `require_tls_for_login`，凭据仍会暴露（配置项默认关闭是为让 E2 独立测试 I2；生产应开启）。

## 3. E2 认证暴力破解

**步骤**：`attacks/e2_bruteforce/wordlist.txt` 为 200 条确定性合成弱口令（`lab-secret-1` 位于第 120 行）；`bruteforce.py` 每次尝试新建 TCP 连接，`USER alice` + `PASS <candidate>`，上限 500 次 / 30 s；不因 421 睡眠，记录阻断次数与直方图，避免人为拉长实验。

**结果产物**：`results/e2_baseline.json(.jsonl)`、`results/e2_v2.json(.jsonl)`。

| 指标 | baseline | v2（I2） |
| --- | --- | --- |
| success | **true**（`lab-secret-1`，第 120 次） | **false** |
| attempts | 120 | 200 |
| total_seconds | 0.04 | 0.07 |
| attempts_per_second | 3192.95 | 2826.23（含被拒连接，非有效口令猜测率） |
| first_success_seconds | 0.038 | — |
| blocked_421 | 0 | **199** |
| reply_histogram | `{230: 1, 530: 119}` | `{421: 199, 530: 1}` |

**分析**：baseline 无任何延迟/锁定，本地隔离网内约 0.04 s 完成 120 次尝试即命中口令，证明 RFC 959 默认语义的暴力破解可行性。v2 在第一次错误口令后立即按 `2s × 2^(failures-1)` 锁定该 `(172.28.0.21, alice)`，后续 199 次（包括第 120 条正确密码）均得到 `421 too many attempts, retry in 2s`，全程有效口令猜测仅 1 次，攻击失败。`blocked_421` 即阻断证据。

**残余风险**：限速状态为单进程内存结构（重启清零）；多源 IP 分布式攻击可绕过单 IP 维度；`(IP,账号)` 锁定可能被恶意用于针对特定账号的临时 DoS（spec 7.1 I2 已标注）；生产应配合账号维度上限、CAPTCHA/延迟、日志告警或 fail2ban 类联动。

## 4. E3 FTP Bounce（`PORT` 滥用与端口扫描 Oracle）

**步骤**：victim 仅在 9999/10000 监听且只接受来自 `172.28.0.10` 的连接，9998 未监听作对照；attacker 登录后对每个端口发送 `PORT 172,28,0,30,p1,p2`，随后 `LIST`，根据首个 LIST 应答（150/125=连接成功，425=连接失败）推断端口状态；victim 的 JSONL 记录来源 IP 与端口。v2 下 `bounce.py` 登录若遇 E2 遗留的 421 会按 `retry in Ns` 等待重试，以隔离 I2 对 I1 结果的干扰。

**结果产物**：`results/e3_baseline.json`、`results/e3_baseline_victim.jsonl`、`results/e3_v2.json`、`results/e3_v2_victim.jsonl`。

| Policy | 目标端口 | PORT 应答码 | LIST 首应答 | LIST 最终应答 | oracle_open | victim 侧 |
| --- | --- | --- | --- | --- | --- | --- |
| baseline | 9999（开放） | 200 | **150** | 226 | **true** | 1 条 accepted，来自 `172.28.0.10:9999` |
| baseline | 9998（关闭） | 200 | **425** | — | false | 无 |
| v2 | 9999（开放） | **501** | 425 | — | false | 0 条 accepted |
| v2 | 9998（关闭） | **501** | 425 | — | false | 0 条 accepted |

**分析**：baseline 中 victim 看到的连接来源是 **FTP Server** `172.28.0.10` 而非 attacker `172.28.0.21`，证明服务器被借用为网络跳板；开放/关闭端口分别得到 `150/226` 与 `425`，构成可靠端口扫描 Oracle（`bounce_success=true`，`success_by_port={9999:true,9998:false}`）。v2 的 `V2Policy.validate_port_target` 校验目标 IP 必须等于控制连接对端 IP 且端口 ≥1024，attacker 请求 victim 地址被 `501` 拒绝，victim 无连接记录，`bounce_success=false`。PASV 监听对端校验同时阻止异源客户端抢占监听端口（I4 仅作设计）。

**残余风险**：I1 破坏 RFC 959 原生“第三方传输”及部分 NAT/代理场景，且未限制与客户端同 IP 的其它端口（同机恶意进程仍可能被利用，但在威胁模型 A4 下属客户端自身主机）；完整数据连接身份绑定（一次性 token + TLS 客户端证书）留作 I4。

## 5. 性能开销（RQ3）

由 `scripts/benchmark.py` 在同一次运行中分别对 baseline 与 v2 测量（v2 启用 `AUTH TLS` + `PBSZ 0` + `PROT P`，自签证书不校验），每次登录为独立 TCP+TLS+登录流程，5 次；文件为确定性伪随机数据，所有传输均做 SHA-256 校验。产物：`results/perf_baseline.json`、`results/perf_v2.json`。

| 指标 | baseline | v2 | 变化 |
| --- | --- | --- | --- |
| 登录均值 / 中位数 (ms) | 0.45 / 0.29 | 2.36 / 1.95 | +424.76% / +573.03% |
| 登录 min / max (ms) | 0.25 / 0.89 | 1.80 / 3.92 | +616.53% / +338.69% |
| 1 KB 上传 / 下载 (MiB/s) | 1.60 / 1.89 | 0.02 / 0.02 | -98.67% / -98.90% |
| 1 KB 上传 / 下载耗时 (s) | 0.0006 / 0.0005 | 0.0459 / 0.0470 | 主要来自每连接 TLS 握手 ~45 ms |
| 1 MB 上传 / 下载 (MiB/s) | 757.12 / 782.70 | 192.67 / 253.98 | -74.55% / -67.55% |
| 100 MB 上传 / 下载 (MiB/s) | 1627.83 / 2066.17 | 979.38 / 1456.12 | -39.84% / -29.53% |
| 完整性（所有尺寸） | 全部 true | 全部 true | — |

**分析**：登录延迟增加约 2 ms，来自控制通道 `AUTH TLS` 握手与 `PBSZ/PROT` 往返；小文件（1 KB）吞吐受每个数据连接独立 TLS 握手固定开销主导（~45 ms，绝对吞吐无意义，应看耗时）；大文件（100 MB）吞吐下降约 30–40%，主要来自 TLS 加解密与分块；全部上传/下载哈希一致。v2 的双通道结构要求**每个数据连接都重新做一次 TLS 握手**，这是协议结构性的固定成本；生产中可通过 TLS session resumption/ticket（受客户端与 Python/OpenSSL 行为影响，lftp 等对 session reuse 有要求）或长连接复用缓解，但会引入额外状态与兼容性问题。

## 6. 标准互操作与兼容性矩阵

`make test-interop` 在 client 容器内对运行中的 lab 执行 `tests/test_interop.py`（ftplib/lftp/curl 真实工具，PASSIVE 与 PORT 主动两种数据模式，登录、列目录、上传、下载、SHA-256 校验）。产物：`results/interop_baseline.txt`（6 passed, 5 skipped）、`results/interop_v2.txt`（8 passed, 2 skipped, 1 xfailed）。

| 客户端 / 模式 | Baseline | v2（AUTH TLS + PROT P） | 说明 |
| --- | --- | --- | --- |
| Python `ftplib` PASSIVE | PASS | PASS（`FTP_TLS.prot_p()`） | NFR-5 完整往返 |
| Python `ftplib` PORT 主动 | PASS | PASS | 主动模式客户端仍为 TLS client，服务端为 TLS server（RFC 4217 §7） |
| `lftp` PASSIVE | PASS | PASS（下载 + 上传往返，0/~29B–256KB 验证） | 修复前小文件无 `close_notify` 导致 426；现服务端按 abrupt TLS EOF 排空缓冲后提交 |
| `lftp` PORT 主动 | PASS | PASS（下载 + 上传往返） | 同上；主动模式同样验证 |
| `lftp` 仅控制 TLS（PROT C） | 不适用 | PASS（`pwd` 登录成功） | 说明控制 TLS 与数据 TLS 可独立协商 |
| `curl` PASSIVE | PASS（上传/列表/下载） | PASS（`--ftp-ssl-reqd --insecure`，上传/列表/下载） | 数据通道先发 ClientHello 的客户端也正常 |
| `curl` PORT 主动 | PASS（上传/列表/下载） | **XFAIL（已知客户端限制）** | 实测 curl 在数据连接 accept 后不发送 TLS ClientHello（TCP 记录 0 字节应用负载），服务端按 RFC 4217 作为 TLS server 等待，10 s 数据超时后回 426；服务端行为符合规范。测试对 v2 条件标记 `xfail(strict=False)`，baseline 保持硬性断言。 |

**工程发现记录**：集成联调中复现并修复了两个真实兼容性问题，均与协议时序/健壮性相关：
1. **提前 ClientHello 丢失**：最初通过 `asyncio.start_server`/`open_connection` 建立数据流，curl/lftp/自写客户端在发送 `RETR/STOR` 前就开始 TLS 握手，ClientHello 被 `StreamReader` 预读，导致后续 `start_tls()` 永远握手超时并返回 426。改为 raw socket 保存已连接 socket，`150` 之后通过 `loop.connect_accepted_socket(..., ssl=...)` 或后台握手任务升级，同时兼容 ftplib 的“先读 150 再握手”时序。
2. **lftp 小文件 PUT 丢数据/426**：lftp 在 PROT P 上传小文件时关闭数据连接不发 TLS `close_notify`（发送 FIN 后立即关闭 socket）；TLS 1.3 的 post-handshake NewSessionTicket 会在 FIN 之后到达并触发客户端 RST，导致 asyncio 以 `ConnectionResetError`/`BrokenPipeError` 形式抛出。服务端在 `build_ssl_context()` 设置 `ctx.num_tickets = 0` 消除该竞态，并把 `ssl.SSLEOFError` / `SSLError('unexpected eof')`（干净的 FIN-without-close_notify）识别为 PROT P 数据流结束：先抽取 `StreamReader` 中已解密的缓冲字节再 `os.replace` 提交。TCP RST/abort 仍视为异常中断，返回 426 并保留旧文件；明文 RST、超时、超限语义不变（`tests/test_file_transfer.py::test_v2_prot_p_rst_abort_does_not_corrupt` 覆盖）。

## 7. 与标准 FTPS（RFC 4217）的差异与结构性讨论

**已实现子集**：显式 `AUTH TLS`（兼容 `AUTH SSL` 别名）、`PBSZ 0`、`PROT P/C`；服务端数据通道 TLS；控制/数据同一自签证书；可选强制登录 TLS 与强制 PROT P。

**与完整 RFC 4217/RFC 2228/2389 的差距**：
- 不实现 `FEAT` 广告（FR-10 明确要求 `FEAT` 返回 502，以便验证现代客户端回退；RFC 4217 §6 要求若支持 FEAT 必须广告 AUTH/PBSZ/PROT）。真实 FTPS 客户端因此需显式开启 FTPS 选项（测试中已用命令行选项指定）。
- 不实现 `CCC`（清除控制通道）、`REIN`、`AUTH TLS-C`（接受 SSL 别名）、`PROT S/E`（仅 P/C）、TLS 客户端证书认证、`PBSZ` 非 0 值。
- 不实现 `EPSV/EPRT`（IPv6/NAT 扩展）、`SIZE/MDTM/DELE/REST/MLSD` 等扩展命令；测试清理仅 best-effort，lab 容器在 `down/up` 时重置根目录。
- 证书为实验自签且客户端禁用校验，未涉及 PKI/OCSP/主机名校验；TLS 版本/套件依赖系统 OpenSSL 默认（当前协商 TLS 1.3），未做套件白名单。
- 未强制 TLS 会话复用/ticket 策略；lftp 等实现曾严格要求数据通道复用控制通道 TLS session，我们的正确处理是支持独立握手并最终兼容（lftp 实测通过），与生产 FTPS 服务器普遍采用的 session reuse 策略不同。

**结构性结论（RQ2）**：FTP 的双通道模型使“控制连接认证”与“数据连接身份”天然解耦，FTP Bounce（E3）、PASV 端口抢占（E4）、防火墙 NAT 与数据 TLS 重复握手都源于此。I1/I3 是在遗留双通道上打补丁：有效但破坏原生第三方传输语义，且无法仅靠协议内加密消除端口劫持/中介滥用风险。要从根本上解决，需要单通道或显式绑定数据连接的设计（如 SFTP over SSH，或 I4 的 token 绑定 + 客户端证书），这正是 FTPS 与 SFTP 在工程安全上的核心差异。

## 8. 选做项 E4/E5 状态

- **E4（PASV 数据连接劫持）**：保留设计草案（`attacks/e4_hijack/README.md`）；在 A2 下需抢占 PASV 端口，需额外网络位置/预测时序工具与更细的竞争测量；I4 一次性 token/绑定校验为设计讨论，未编码。
- **E5（解析器健壮性/Fuzzing）**：未单独编写随机 fuzzer；`tests/test_protocol_errors.py` 已覆盖超长行、无换行丢弃、裸 LF、空行、非法 UTF-8/NUL、分片/粘包、截断 EOF、控制连接 RST、并发畸形客户端、数据超时与不完整 STOR 等类别，全部通过且服务端存活，同时区分“协议无规定行为（如无长度上限）→实现需设界”与“协议固有语义”。完整 fuzzing 可作为后续拓展。
- **I3b**（优先加分项）已实现并实测通过（fptlib/lftp/自写客户端/curl 被动）；`curl` 主动 FTPS 局限性如上。

## 9. 可复现命令与证据包

```bash
make test                                  # 宿主机单元/协议测试（无需 Docker）
make exp-baseline                          # 重置 lab 为 baseline，运行 E1/E2/E3 + baseline interop
make exp-v2                                # 重置 lab 为 v2，运行 E1/E2/E3 + v2 interop
make bench-baseline && make bench-v2       # 性能对比（1KB/1MB/100MB）
make exp-all                               # 以上全部 + report
make report                                # 仅由 results/ 重新生成 results/report.md
```

证据清单：`results/e1_baseline.pcap|json`、`results/e1_v2.pcap|json`、`results/e2_baseline|v2.json(.jsonl)`、`results/e3_baseline|v2.json`、`results/e3_baseline_victim.jsonl`（v2 为空文件表示无连接）、`results/perf_baseline|v2.json`、`results/interop_baseline|v2.txt`、`results/server.jsonl`（审计日志）、`results/report.md`（自动汇总）。
