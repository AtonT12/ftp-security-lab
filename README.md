# ftp-sec-lab

一个忠实于 RFC 959 的自研 FTP Client-Server（baseline），在完全隔离的 Docker 实验网络中复现 FTP 的**协议固有（inherent）安全缺陷**（E1 明文窃听、E2 认证爆破、E3 FTP Bounce），再用 v2 改进原型（I1 + I2 + I3a + 加分项 I3b）量化安全收益、性能代价与标准客户端兼容性。

完整任务书见 `ftp_spec.md`；威胁模型、架构、实验分析与一页汇报见 `docs/`；自动生成的对比结论见 `results/report.md`。

## 快速开始

环境要求：Python 3.11+、Docker + Docker Compose、首次构建需要网络拉取基础镜像/依赖。宿主机需安装 `requirements.txt` 中的 pytest 依赖以运行单元测试：

```bash
python3 -m pip install -r requirements.txt
make test                # 宿主机单元/协议测试（无需 Docker）
make exp-baseline        # 构建并启动 baseline lab -> E1/E2/E3 + baseline 互操作测试
make exp-v2              # 切换 v2 lab -> E1/E2/E3 + v2 互操作测试
make bench-baseline      # baseline 登录延迟与 1KB/1MB/100MB 吞吐基准
make bench-v2            # v2（AUTH TLS + PBSZ/PROT P）基准
make report              # 由 results/ 生成 results/report.md（不编造缺失数据）
make exp-all             # 串行：exp-baseline -> exp-v2 -> bench-baseline -> bench-v2 -> report
```

也可以手动控制实验床并对当前运行环境单独跑某项实验：

```bash
FTP_POLICY=baseline make lab-up
make exp-e1               # 抓包 + tshark 还原凭据/文件
make exp-e2               # 200 条词典在线爆破（含 421 统计）
make exp-e3               # PORT 滥用 / victim 端口扫描 Oracle
make test-interop         # 当前策略下的 ftplib/lftp/curl 主动+被动互操作矩阵
FTP_POLICY=v2 make lab-up # 切到 v2（TLS）
FTP_POLICY=v2 make exp-e1 # 同样的 E1；应无法还原凭据与文件
make lab-down             # 停止并清理容器
```

`make exp-e1/e2/e3/bench` 作用于**当前正在运行的 lab**，所以策略变量需与启动时一致（或直接使用 `exp-baseline`/`exp-v2`/`bench-baseline`/`bench-v2`，它们会自动重置实验床并重建镜像）。`make lab-up` 会等待 server `172.28.0.10:2121` 与 victim `172.28.0.30:9999` 就绪后再返回。

## 配置与安全边界

- **配置**：`config/server.example.json`（外部模板，不硬编码在源码中；账号均为虚构实验室测试账号）。`server.py` 通过 `--config` 加载；Compose 将其只读挂载到 server 容器。
- **v2 TLS**：显式 `AUTH TLS`（兼容 `AUTH SSL` 别名）、`PBSZ 0`、`PROT P/C`；服务端启动时使用镜像内自签证书 `/certs/server.crt|key`（SAN `IP:172.28.0.10`），客户端使用 `--insecure`/`verify_tls=False`。可选配置：
  - `server.tls.require_tls_for_login`：true 时 v2 明文 `USER/PASS` 返回 534（默认 false，使 E2 在 v2 下可独立演示 I2）。
  - `server.tls.require_prot_p`：true 时未 `PROT P` 的传输被拒（默认 false，使 E3 可独立演示 I1）。
- **隔离**：`lab/docker-compose.yml` 的 `labnet` 为 `internal: true`，子网 `172.28.0.0/24`，无外网/宿主机端口；固定 IP：server `.10`、client `.20`、attacker `.21`、victim `.30`；`tap` 共享 server 网络命名空间抓包。
- **护栏**：攻击脚本与 `scripts/benchmark.py` 调用 `attacks/lab_guard.py::assert_in_lab()`，只允许 IP 字面量且位于 `172.28.0.0/24`（及 `127.0.0.0/8` 本机自测），主机名与其他 IP 一律拒绝；爆破/扫描脚本的 Makefile 调用带尝试次数/时间上限。
- **审计日志**：server 输出 JSON Lines 至 `results/server.jsonl`（同时 stdout），记录时间戳、会话 ID、源 IP/端口、命令、应答码、认证结果与文件操作；`PASS` 参数始终脱敏为 `PASS ***`。

## 自写客户端

```bash
# 交互式 / 管道脚本（stdin 非 TTY 时任一命令失败则退出码 1）
docker exec -it ftp_client python -m client.cli 172.28.0.10 2121
# v2（控制+数据 TLS，自签证书）
docker exec -it ftp_client python -m client.cli 172.28.0.10 2121 --tls --prot-p --insecure
```

支持命令：`connect HOST [PORT]`、`login USER PASS`、`pwd`、`cd PATH`、`ls [PATH]`、`get REMOTE [LOCAL]`、`put LOCAL [REMOTE]`、`mode pasv|port`、`quit`。`client.connection.FTPConnection` / `client.commands.FTPClient` 可直接导入并复用于攻击脚本与基准测试。

## 目录结构

```
config/server.example.json     服务器/账号/资源上限/ TLS 外部配置模板
server/
  server.py                     asyncio 入口、start_ftp_server、日志与策略装配
  session.py                    单连接会话、状态机、日志脱敏、PASV/PORT 状态复位
  command_parser.py             CRLF 严格分帧、行长度上限、半包/超长行/空闲超时
  command_handler.py            RFC 959 命令分发与业务处理（baseline/v2 共用）
  data_connection.py            raw-socket PASV/PORT 数据通道 + 服务端 TLS 升级
  filesystem.py                 用户根目录沙箱（symlink resolve 后 containment）
  security.py                   SecurityPolicy / V2Policy（I1、I2）与 TLS 开关
  config.py / protocol.py / users.py
client/
  connection.py                 同步 socket 控制/数据通道、AUTH TLS、PROT P、PASV/PORT
  commands.py                   FTPClient 高层命令与二进制传输
  cli.py                        交互/可脚本化 CLI
attacks/
  lab_guard.py                  目标白名单护栏
  e1_sniff/                     capture.sh + analyze.py（tshark 还原凭据/文件哈希）
  e2_bruteforce/                wordlist.txt（200 条）+ bruteforce.py（速率/421 统计）
  e3_bounce/                    bounce.py（PORT 滥用 + 端口扫描 Oracle）
  e4_hijack/, e5_fuzz/          选做实验设计说明（I4/E5 未单独实现）
scripts/
  benchmark.py                  登录延迟 + 1KB/1MB/100MB 上传下载吞吐/完整性
  report.py                     聚合 results/ -> results/report.md
lab/
  docker-compose.yml            5 容器 internal 隔离网络（server/tap/client/attacker/victim）
  Dockerfile.{server,client,attacker,victim,tap}
  victim_echo_server.py         仅接受来自 server IP 的第三方 TCP 靶机
  sample/greeting.txt           E1 样例文件（29 B）
tests/
  test_authentication.py        认证状态机、I2 退避锁定、TLS 登录/PBSZ/PROT
  test_commands.py              命令集、应答码、并发会话隔离、日志结构
  test_file_transfer.py         主动/被动传输、哈希一致、上传上限、原子 STOR、TLS 数据通道
  test_filesystem_security.py   路径穿越/symlink 逃逸/双用户隔离
  test_protocol_errors.py       超长行/畸形输入/半包/截断/RST/空闲超时/并发畸形客户端
  test_interop.py               ftplib/lftp/curl PASSIVE/PORT 互操作（需 FTP_HOST）
docs/
  threat_model.md               威胁模型（A1–A4、资产、信任假设、范围）
  architecture.md               拓扑、模块、状态机、双通道 TLS 设计、策略与健壮性
  security_analysis.md          E1–E3 实测、性能/兼容性对比、FTPS 差异与残余风险
  advisor_brief.md              一页式导师汇报材料
results/                        运行产物（pcap、JSON/JSONL、报告；多数被 .gitignore 忽略）
Makefile / requirements.txt / pytest.ini / ftp_spec.md
```

## 实验结果与已知限制

- 自动汇总见 **`results/report.md`**，分析见 **`docs/security_analysis.md`**。核心数字：baseline 下 E1 可完整还原凭据与 29 B 文件 SHA-256；E2 以 120 次尝试/0.038 s 命中弱口令；E3 通过 server 来源连接与 `150/226` vs `425` 构成端口 Oracle。v2 下：E1 无法还原凭据/文件；E2 199/200 次被 421 阻断且未命中；E3 PORT 被 501 拒绝且 victim 无连接。
- **性能代价**：v2 登录均值 0.45→2.36 ms（+424.76%）；100 MB 上传/下载 1628/2066→979/1456 MiB/s（约 -40%/-30%）；1 KB 小文件受每数据连接 TLS 握手固定开销影响（~1 ms→~46 ms）；所有尺寸 SHA-256 完整一致。
- **互操作矩阵**（`make test-interop`）：baseline 6 passed / 5 skipped（v2 专属用例跳过）；v2 8 passed / 2 skipped / 1 xfailed。`ftplib` 与 `lftp` 在 PASSIVE 与 PORT 主动模式下均通过登录/列目录/上传/下载哈希校验；`curl` PASSIVE 通过；**`curl` 主动模式 FTPS 为已知客户端限制**：接受服务端数据连接后不发送 TLS ClientHello（TCP 0 字节应用负载），服务端按 RFC 4217 作为 TLS server 等待并 10 s 后返回 426；baseline 的 curl 主动模式正常，v2 主动用例标记为条件 xfail。`lftp` 小文件无 `close_notify` 的 PROT P 上传由服务端兼容逻辑处理（禁用 TLS 1.3 post-handshake tickets 消除 FIN→RST 竞态，仅将干净 FIN-without-close_notify 视为 EOF 并排空已解密缓冲后原子提交）；明文/TLS RST、超时、超限仍严格 426/552。
- **未实现/设计保留**：选做 E4（PASV 数据连接劫持脚本）与独立 E5 fuzz 工具为设计/测试覆盖层面（`test_protocol_errors.py` 已覆盖畸形输入类别）；I4/I5 仅设计讨论。`DELE`/`SIZE`/`MDTM`/`EPSV`/`EPRT`/`FEAT` 等非 MVP 命令返回 502；`FEAT` 不广告 TLS（FR-10 要求返回 502 以验证客户端回退 PASV）。
- **证书与凭据**：全部为虚构实验室数据/自签证书；生产化应开启 `require_tls_for_login`/`require_prot_p`、启用证书校验与真实 PKI，并补充多维度限流/日志集中化。

## 许可与伦理

仅用于受控课程实验环境；所有攻击代码必须保持在 `internal: true` 的实验网络内运行，禁止指向任何非本项目容器或公网目标。
