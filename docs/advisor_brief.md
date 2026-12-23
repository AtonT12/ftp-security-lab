# 导师汇报材料（一页式）：FTP 协议固有安全缺陷与 v2 改进原型

**项目**：基于 RFC 959 的自研 FTP Client-Server 安全实验（隔离 Docker 实验床，Python 3.11 stdlib）  
**范围**：Baseline（v1）忠实复现协议设计缺陷 → 自动化实验 E1–E3 → v2 改进 I1+I2+I3a（并完成加分项 I3b）→ 安全/性能/兼容性量化对比  
**仓库状态**：可运行；`results/` 含 pcap、JSON/JSONL、报告；文档见 `docs/threat_model.md`、`docs/architecture.md`、`docs/security_analysis.md`

## 1. 缺陷的设计根源（RQ1）

1. **无传输加密**（E1）：RFC 959 控制与数据双通道均为明文，凭据、指令、文件内容裸奔。
2. **无失败限速/锁定**（E2）：RFC 2577 只提建议，非强制；弱口令可被高速在线枚举。
3. **PORT 可指向任意第三方**（E3）：服务器主动连接且不校验对端身份 → 被滥用为跳板与端口扫描 Oracle。
4. **双通道身份解耦**（结构根源）：数据连接与已认证控制会话无绑定（E4 设计讨论）；PASV 监听可被抢占。

## 2. 实测证据（Baseline vs v2）

| 实验 | Baseline | v2 改进 | 结果 |
| --- | --- | --- | --- |
| E1 窃听 | pcap 还原 `alice / lab-secret-1`；29 B 文件 SHA-256 完全一致 | I3a `AUTH TLS` + I3b `PBSZ 0`/`PROT P` | v2 pcap 凭据 0、文件 0；仅 `AUTH TLS` 明文可见 |
| E2 爆破 | 120 次尝试/0.038 s（~3193 次/秒）命中；`{230:1,530:119}` | I2 `(IP,账号)` 指数退避 + 临时锁定 | v2 200 次全失败：1×530 + **199×421**；success=false |
| E3 Bounce | PORT 9999→LIST 150→226；9998→425；victim 记录来源 **172.28.0.10（Server）** | I1 IP 必须匹配控制对端 + 端口 ≥1024 + PASV 对端校验 | v2 PORT→**501**，LIST→425；victim 0 连接；bounce 失败 |
| 性能 | 登录均值 0.45 ms；100 MB 上传/下载 1628 / 2066 MiB/s；完整性全部 true | I3a+b | 登录 2.36 ms（+425%）；100 MB 980 / 1456 MiB/s（-40%/-30%）；1 KB 传输 ~1→~46 ms（每连接 TLS 握手）；完整性全部 true |
| 互操作 | `ftplib`/`lftp`/`curl` × PASSIVE/PORT 全部通过（6 passed） | v2 | `ftplib` 双模式、`lftp` 双模式（含 PUT/GET）、`curl` PASSIVE 通过（8 passed）；`curl` PORT 因客户端主动模式不发 ClientHello 为已知限制（1 xfailed，证据：TCP 0 负载，服务端按 RFC 4217 等待后 426） |

完整数字与命令见 `results/report.md` 与 `docs/security_analysis.md`。

## 3. 关键设计取舍与代价（RQ2/RQ3）

- **I1**：一行策略解决 bounce，但破坏 RFC 959 原生第三方传输（FTP 代理/站点间传输）并可能影响 NAT/代理场景；未绑定数据连接身份（I4 仅设计）。
- **I2**：有效阻断单源弱口令爆破，但分布式多 IP 仍可绕过；`(IP,账号)` 锁定可被恶意用于账号 DoS，需配合上限/监控。
- **I3a/I3b**：显式 FTPS 子集（`AUTH TLS`/`PBSZ 0`/`PROT P/C`），兼容 ftplib/lftp/curl 被动；每个数据连接独立 TLS 握手带来小文件固定开销；未实现 `FEAT/CCC/REIN` 等完整 RFC 4217 特性，证书为 lab 自签。
- **与 FTPS/SFTP**：FTPS 是在双通道遗留协议上打补丁，无法从结构上消除数据连接身份/端口抢占问题；SFTP 单通道复用 SSH 身份与加密，工程上更彻底。本项目证明“协议内加密可显著降低泄露，但结构性缺陷需要协议结构改动”。
- **工程修复记录**：联调发现并修复了 asyncio StreamReader 预读提前 ClientHello 导致 TLS 握手失败，以及 lftp 小文件无 `close_notify` 导致 426/丢数据；两者均纳入测试与回归矩阵。

## 4. 残余风险与后续建议（供导师决策）

1. **研究重心**：MVP 后优先拓展攻击面（E4 数据连接劫持、完整 Fuzzing/E5）还是深入安全改进的性能/开销建模（TLS session reuse、数据通道复用）？
2. **兼容性取舍**：坚持对传统 FTP 客户端向后兼容（I1 已破坏第三方传输），还是允许破坏性新协议（单通道/token 绑定/I5 Challenge-Response）？
3. **评估严谨度**：是否需要补充半形式化安全论证或与真实 FTPS/SFTP 实现对照实验？
4. **成果形式**：结题报告偏工程实现还是偏安全研究论文风格？
5. **生产化选项**：部署时应明确开启 `tls.require_tls_for_login` 与 `tls.require_prot_p`，并补 PKI 证书校验、密钥管理、日志集中化与多维度限流。

**复现入口**：`make test`；`make exp-baseline`；`make exp-v2`；`make bench-baseline bench-v2`；`make exp-all`（一键顺序复现并生成 `results/report.md`）。所有实验在 `internal: true` Docker 网络 `172.28.0.0/24` 内，`lab_guard` 拒绝白名单外目标。
