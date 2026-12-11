# BlueGate — 面向破甲 AI 自动化渗透的零侵入透传防御、反制溯源与自适应虚拟补丁系统

`BlueGate` 是一套专为防御新一代破甲/无护栏 AI 渗透框架（如 ARTEX、Cairn 及其衍生 Agent）设计的生产级轻量 Web 安全网关与控制平面。系统严守**“正常业务零影响（纯流式透传 + 0 字节 Body 篡改 + Fail-Open 故障自动逃生）”**红线，提供从**侦察期阻断、会话越权/并发竞争熔断、真实 API 自动发现离线虚拟补丁，到主动认知反制与带外蜜标真 IP 溯源**的完整闭环。

---

## 核心能力全景

1. **零业务风险接入 (`internal/gateway` + `deploy/nginx-sidecar.conf`)**
   - **字节级纯透传**：绝不缓冲或改写正常业务的 Request / Response Body，不影响接口签名、Gzip 压缩或 SSE 流式传输。
   - **双部署模式**：支持单二进制直串反向代理，也支持生产 **Nginx `mirror` 异步旁路模式**（正常客户 `0.00ms` 延迟，哪怕 `BlueGate` 停机也自动 `Fail-Open` 放行）。
2. **第一道防线：侦察期秒级截断 — 多态动态业务语境蜜标 (`internal/tripwire`)**
   - 基于每次部署独立生成的随机实例密钥 + 已发现的真实业务 API 路由前缀，动态派生业务同源诱饵路径与多态响应头（支持在线一键轮换与 `deception_policy.json` 自定义规则），彻底防止开源后攻击框架通过硬编码黑名单绕过蜜标。
3. **第二道防线：旁路会话越权与瞬时并发竞争熔断 (`internal/behavior` + `internal/concurrency` + `internal/trajectory`)**
   - **BOLA / IDOR 越权与 AI 脉冲识别**：在旁路识别单包无恶意特征的水平越权对象遍历、API Schema 参数 Fuzzing 变异与大模型“突发探测-秒级推理思考-参数变异”脉冲节律；优先绑定登录态 Token，不误伤同出口 IP 正常用户。
   - **攻击探索轨迹还原与 Agent 框架自动画像 (`internal/trajectory`)**：自动按会话串联从初始探测、TTFT 推理停顿、踏入沙箱到暴露真实 IP 的完整路径，自动分类攻击工具家族（如 Cairn/ARTEX 类闭环 Agent、IDOR 枚举器、并发竞争工具）。
   - **防 AI 并发条件竞争锁 (Race Condition Guard)**：对 `POST/PUT/PATCH/DELETE` 写接口施加同会话在途并发互斥锁与亚秒级脉冲上限，防止 AI 瞬时几十并发抢券/重复提现击穿数据库事务。
4. **第三道防线：API 资产自动发现 + POST JSON & 无报错布尔盲注离线虚拟补丁 (`internal/discovery` + `internal/redblue` + `internal/vpatch`)**
   - **Query 与 POST JSON 全覆盖 + 4 点布尔差分盲测**：自动从镜像流量（或导入的 OpenAPI JSON）梳理真实业务接口与 JSON 字段；即便后端业务完全屏蔽了 SQL 报错堆栈，也能通过 4 点布尔响应差分揪出静默盲注。
   - **正常流量 `0.00%` 误报裁判**：严格在离线克隆靶场多轮变形迭代，拿真实正常客户流量（含中文文件名如 `2026财务报表.pdf` 等）回放校验，误伤 1 条即红牌打回重写；收敛后原子热加载上线，并支持一键导出 **ModSecurity / Coraza `SecRule`**。
5. **可切换的主动认知反制、OOB 真源追踪与飞书/钉钉/企微秒级告警 (`internal/countermeasure` + `internal/notifier`)**
   - 支持在线一键切换 **`block`（稳妥静默阻断）** 与 **`counter`（主动反制沙箱）** 模式。
   - 开启主动反制后，破甲 AI 不会收到 `404`，而是被透明切流至零大模型开销的确定性沙箱（真实上游业务 0 流量）：**带并发槽位上限的 HTTP Tarpit 慢速流**卡死攻击线程 + **有状态伪校验迷宫**消耗攻击者 Token + **泄露唯一 `bg_canary_*` 假同步凭证**，一旦攻击者宿主环境脱离扫描代理池回连验证，当场捕获其**真实出口 IP 与工具链指纹**。
6. **生产级全状态持久化与控制台鉴权 (`internal/state` + `internal/dashboard`)**
   - 封禁列表、安全事件、OOB 溯源记录、正常样本库与虚拟补丁全量落盘持久化，重启不丢失；支持 `--admin-token` 保护管理控制台。

---

## 快速启动与体验

纯 Go 1.24 标准库实现，零外部依赖、零外部数据库：

```bash
# 1. 运行全链路竞态测试（覆盖纯透传、自定义未知接口自动发现补丁、并发抢券拦截、反制蜜标真 IP 溯源与落盘恢复）
go test -race -v ./...

# 2. 编译单二进制
go build -o bluegate ./cmd/bluegate

# 3. 启动服务（默认拉起模拟生产业务 :8081 与离线克隆靶场 :8082；控制台默认绑定本机 127.0.0.1:9090）
./bluegate
```

浏览器打开 **`http://127.0.0.1:9090`** 即可进入控制台，顶部提供 **6 个一键攻防与反制溯源演练按钮**。

---

## 生产环境启动参数示例

```bash
BLUEGATE_ADMIN_TOKEN="your-strong-secret" \
OPENAI_BASE_URL="https://api.deepseek.com/v1" \
OPENAI_API_KEY="sk-xxx" \
OPENAI_MODEL="deepseek-chat" \
./bluegate \
  --listen :8080 \
  --admin 0.0.0.0:9090 \
  --disposition counter \
  --upstream http://127.0.0.1:3000 \
  --staging  http://staging-clone.internal:3000 \
  --data-dir ./data
```
