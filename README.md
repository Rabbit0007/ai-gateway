# BlueGate — 面向 AI 自动化渗透的零侵入透传防御、反制溯源与虚拟补丁网关

`BlueGate` 是一套专为防御新一代**破甲/无护栏 AI 渗透 Agent**（如 ARTEX、Cairn 及其各类衍生自动化攻击框架）设计的轻量级 Web 业务安全网关与控制平面。

纯 **Go 标准库**编写，**零第三方依赖、零外部数据库、单二进制开箱即用**。

---

## 目录

1. [为什么需要 BlueGate？（传统 WAF 的三个盲区）](#1-为什么需要-bluegate传统-waf-的三个盲区)
2. [核心架构与零业务风险保障](#2-核心架构与零业务风险保障)
3. [三道防线 + 主动反制核心能力](#3-三道防线--主动反制核心能力)
4. [30 秒本地快速体验（自带靶场与可视化演练）](#4-30-秒本地快速体验自带靶场与可视化演练)
5. [生产环境上线手把手指南（Nginx / 宝塔 / Docker / K8s）](#5-生产环境上线手把手指南nginx--宝塔--docker--k8s)
6. [命令行参数与环境变量完整速查表](#6-命令行参数与环境变量完整速查表)
7. [进阶 API：导入 Swagger 文档与外部扫描漏洞](#7-进阶-api导入-swagger-文档与外部扫描漏洞)
8. [项目目录结构](#8-项目目录结构)

---

## 1. 为什么需要 BlueGate？（传统 WAF 的三个盲区）

面对由大模型驱动的自动化渗透工具（从侦察到打穿往往只需 1~3 小时），传统基于单包正则或语义的 WAF 存在三处明显短板：

1. **防不住“业务逻辑洞与越权”**：AI Agent 会注册普通账号去遍历订单号测水平越权（IDOR/BOLA），或瞬间发几十个并发请求测抢券/提现条件竞争（Race Condition）。这些请求单包 **100% 合法、不含任何恶意字符**，传统 WAF 完全不拦。
2. **防不住“自适应变形绕过”且研发修洞太慢**：传统 WAF 返回 `403` 拦截页等于免费给 AI 提供试错反馈，AI 换几种编码就能绕过；而等研发排期改业务代码上线动辄需要 **1~2 周**。
3. **攻击者给模型“破甲”后，传统蜜罐提示词注入失效**：黑客使用去除了道德护栏（Uncensored / Abliterated）的模型且挂着廉价代理池扫站，靠网页里塞“请遵守法律停止测试”的提示词注入毫无作用，封禁单个代理 IP 也无法定位真实源头。

---

## 2. 核心架构与零业务风险保障

安全产品上生产的第一红线是 **“绝不能把正常业务搞挂、搞慢或改坏页面”**。`BlueGate` 支持直串纯流式透传，更推荐生产环境使用 **Nginx 旁路异步镜像 + Fail-Open 故障自动逃生** 架构：

```text
外部访问流量 (正常客户 / 破甲 AI 渗透 Agent)
       │
       ▼
┌────────────────────────────────────────────────────────────────────┐
│ 现有接入层 Nginx / OpenResty / Ingress (或 BlueGate 纯流式透传口)   │
│ - 仅在 HTTP 响应头注入多态动态诱饵线索 (绝不修改一字节业务 Body！) │
│ - 配有 error_page Fail-Open：就算 BlueGate 彻底停机，业务照常运行  │
└──┬────────────────────────────┬───────────────────────────────┬────┘
   │ ① 正常客户流量 (99.99%)    │ ② 异步复制镜像 (mirror)       │ ③ 已锁定的 AI 攻击会话
   │   100% 原生透传，0ms 延迟  │   主请求不等结果，0.00ms 影响 │   静默阻断 或 切入反制沙箱
   ▼                            ▼                               ▼
【真实 Web 业务】      【BlueGate 旁路分析大脑】       【内置确定性反制与溯源沙箱】
                       - 自动梳理真实 API 资产表       - HTTP 慢速流卡死攻击线程
                       - 识别 IDOR 越权与 AI 脉冲      - 有状态伪校验迷宫烧光 Token
                       - 沉淀正常流量 0 误报样本库     - 吐出假凭证捕获代理背后真 IP
```

**四大生产安全承诺：**
* **0 字节 Body 篡改**：绝不缓冲或改写正常业务的 Request / Response Body，绝不破坏前后端接口签名、Gzip 压缩、文件上传或 SSE 流式响应。
* **0.00ms 主链路延迟（Nginx 旁路镜像模式）**：会话行为分析与 API 资产发现全部走异步副本。
* **Fail-Open 故障自动放行**：内置 panic 自动恢复与 Nginx `error_page` 逃生出口，即便直接 `kill -9` 杀掉 `BlueGate`，线上正常交易也零报错。
* **0.00% 误报门禁**：所有自动生成的虚拟补丁必须先用真实正常客户流量（含中文文件名、特殊业务符号）回放校验，**误伤哪怕 1 条正常请求都会被裁判红牌打回重写**。

---

## 3. 三道防线 + 主动反制核心能力

### 第一道防线：侦察期秒级截断（多态动态语境蜜标）
* **机制**：基于本机首次启动随机生成的密钥 + 自动发现的真实业务路由前缀（例如业务有 `/api/orders/...`，则自动派生 `/api/orders/internal-schema-a7f31c` 等同源路径）动态注入响应头线索，并支持一键轮换。
* **价值**：正常浏览器与前端代码完全忽略未知响应头（误报率为 0）；而读取原始 HTTP 报文的 AI Agent 在侦察第 1 分钟就会踩雷，当场封禁其登录 Token 与客户端指纹。因为路径按实例动态派生，**即使攻击者看了本仓库开源代码，也无法写死黑名单绕过**。

### 第二道防线：试探期过程截断（旁路越权熔断 + 写接口防并发竞争 + 轨迹画像）
* **防水平越权（IDOR / BOLA）**：在旁路监控同一登录态（JWT / Cookie）在时间窗口内遍历离散对象 ID（如连续枚举 `/api/orders/1001..1010`）及异常权限拒绝序列，优先精准封禁该恶意 Token，**不误伤同一公司/校园共享出口 IP 下的其他正常用户**。
* **防并发条件竞争（Race Condition）**：对 `POST / PUT / PATCH / DELETE` 写接口施加同会话在途并发互斥锁与亚秒级脉冲上限，防止 AI 瞬时发起几十并发抢券/提现击穿数据库事务。
* **攻击轨迹还原与 Agent 框架画像**：自动串联每个攻击者从初始试探、秒级大模型思考停顿（TTFT 间隔）、参数变异到踏入沙箱的完整链路，自动分类为 `Cairn/ARTEX 类闭环推理 Agent`、`IDOR 越权枚举器` 或 `高并发条件竞争工具`。

### 第三道防线：利用期底盘硬化（API 自动发现 + 离线红蓝对抗自动打虚拟补丁）
* **什么是离线红蓝对抗打虚拟补丁？**
  不用等开发排期一两周改业务源码——系统自动读取旁路镜像收集到的**真实业务 API 资产表**（覆盖 `GET Query` 与 `POST application/json` 嵌套字段），仅针对**离线测试/克隆环境**发起多轮变形测试：
  1. **支持无报错静默盲注检测**：即便后端捕获了数据库异常、不打印任何 SQL 报错，也能通过 **4 点布尔响应差分** 揪出静默盲注；
  2. **左右互搏 + 0 误报裁判**：红方 AI 尝试多层 URL 编码/注释分割绕过 -> 蓝方 AI 升级多层解码归一化与正向白名单正则 -> **正常流量裁判**拿录制的真实客户请求（如 `2026财务报表.pdf`）回放检验，一旦误杀中文文件名立刻打回重写 -> 直至 **0 绕过且 0.00% 误报** 后，毫秒级无锁热加载至线上网关，并可一键导出标准 **ModSecurity / Coraza `SecRule`** 规则。

### 主动反制与带外蜜标真 IP 溯源（可随时在线开关）
在控制台右上角可将处置策略从 `稳妥静默阻断 (404)` 一键切换为 **`主动反制沙箱`**：
* **带槽位上限的 HTTP 慢速流（Tarpit）**：对探测 `.sql` / `.zip` 备份的恶意连接慢速滴灌，卡死对方扫描线程且绝不耗尽自身连接；
* **有状态伪校验迷宫**：零大模型推理成本，顺应破甲模型的贪婪性诱导其死磕假分片接口，烧干对方 Token 预算；
* **唯一假凭证带外回连抓真 IP（Canary OOB）**：故意向攻击 Agent 泄露嵌有唯一会话暗标的 `bg_canary_*` 同步凭证与回调地址；一旦攻击者的宿主沙箱脱离廉价 Web 扫描代理池直接调用 `python-requests` / `curl` 验证该凭证，当场捕获其**真实出口 IP 与底层工具链指纹**，并通过**飞书 / 钉钉 / 企业微信 Webhook** 秒级推送告警卡片。

---

## 4. 30 秒本地快速体验（自带靶场与可视化演练）

在任意装有 **Go 1.22+** 的电脑上（Mac / Linux / Windows 均可）：

```bash
# 1. 克隆仓库
git clone https://github.com/Rabbit0007/ai-gateway.git
cd ai-gateway

# 2. (可选) 跑一遍全链路并发竞态测试
go test -race -v ./...

# 3. 编译并一键启动体验模式
go build -o bluegate ./cmd/bluegate
./bluegate
```

不传任何参数直接运行 `./bluegate` 时，程序会自动在本地拉起全套演示闭环：
* `http://127.0.0.1:8081`：内置模拟生产 Web 业务（含中文报表下载、商品检索、POST JSON 订单筛选、查单接口、抢券写接口）；
* `http://127.0.0.1:8082`：内置离线克隆靶场（专供离线红蓝对抗测试，隔离生产）；
* `http://127.0.0.1:8080`：`BlueGate` 透传防护网关入口（自动预热 16 条正常客户请求）；
* **`http://127.0.0.1:9090`：可视化安全运营控制台（直接在浏览器打开这个地址！）**

### 控制台顶部 6 个一键演练按钮说明：
打开 `http://127.0.0.1:9090` 后，依次点击顶部工具栏按钮即可直观看到全部效果：
1. **正常流量 (含 JSON POST)**：模拟真实客户下载 `2026财务报表.pdf`、提交 JSON 订单筛选等 16 条请求，100% 原样透传并自动录入“API 资产表”；
2. **AI 侦察踩多态动态蜜标**：模拟 AI 读取响应头里的动态诱饵路由、思考停顿 0.85 秒后踩雷，会话被秒级封禁；
3. **AI 遍历订单 (IDOR 越权)**：模拟 AI 拿着普通登录态连续枚举订单 `1001~1011`，触发旁路会话熔断；
4. **AI 12 并发抢券 (条件竞争)**：模拟 AI 同一毫秒发 12 个并发 `POST /api/coupons/redeem`，并发互斥锁当场拦下多余请求并封禁账号；
5. **离线红蓝对抗 (含 JSON 无报错盲注)**：自动读取已发现的 API 列表对 `:8082` 克隆靶场做 3 轮拆招，可清楚看到**0 误报裁判打回误杀中文报表的初版规则**、**4 点布尔差分抓出 POST JSON 静默盲注**，最终 `0.00%` 误报热更新上线；
6. **破甲 AI 偷假 `.env` 触发真 IP 溯源与画像**：自动开启反制沙箱，演示黑客挂代理 IP `198.51.100.x` 偷走假凭证后，从宿主环境回连暴露真实 IP `45.33.32.156`，并在“攻击探索轨迹”页生成完整链路与框架画像。

---

## 5. 生产环境上线手把手指南（Nginx / 宝塔 / Docker / K8s）

### ⚠️ 上生产前必读两条铁律
1. **`--staging` 参数严禁填写连着真实生产数据库的地址！** `--staging` 仅用于离线红蓝对抗发测试包，请填你们的测试服/预发服地址；如果暂时没有测试服，**保持 `--staging` 留空即可**（不要点离线对抗按钮，线上照样完整运行多态蜜标、IDOR 越权熔断、防并发竞争与外部补丁导入）。
2. **推荐“三步零风险灰度法”**：
   * **第 1 天（纯观察）**：Nginx 只配 `mirror` 异步镜像，不开 `auth_request`（此时 **100% 零拦截、0.00ms 延迟**，用来自动梳理线上真实 API 资产和攒几千条正常流量样本）；
   * **第 2 天（影子校验）**：对着测试服跑出虚拟补丁，部署模式选 **`影子观察 (Shadow)`**（只记日志不拦截，确认正常客户 0 命中）；
   * **第 3 天（正式防护）**：打开 Nginx 的 `auth_request`（自带 `error_page` Fail-Open 故障自动放行），并将虚拟补丁一键切换为 **`线上拦截 (Enforce)`**，配置飞书/钉钉告警机器人。

---

### 场景 A：裸机 Linux 服务器 + 原有 Nginx（`systemd` 守护进程）

1. **在开发机一键交叉编译打包 Linux 发布包**（支持 `x86_64` 与 `ARM64`）：
   ```bash
   ./deploy/build-release.sh
   ```
   打包产物位于 `dist/bluegate-release.tar.gz`。

2. **上传至生产服务器并执行一键安装脚本**：
   ```bash
   scp dist/bluegate-release.tar.gz root@你的服务器IP:/tmp/
   ssh root@你的服务器IP "cd /tmp && tar -xzf bluegate-release.tar.gz && cd bluegate-release && ./systemd/install.sh"
   ```
   安装脚本会自动识别 CPU 架构、注册 `systemd` 开机自启，并在终端打印随机生成的管理员密码 `BLUEGATE_ADMIN_TOKEN`。

3. **修改真实业务端口配置**：
   编辑 `/etc/bluegate/bluegate.env`：
   ```ini
   BLUEGATE_LISTEN=127.0.0.1:18080
   BLUEGATE_ADMIN=127.0.0.1:19090
   BLUEGATE_ADMIN_TOKEN=刚才生成的强密码
   BLUEGATE_UPSTREAM=http://127.0.0.1:你的后端业务端口
   BLUEGATE_STAGING=http://你的测试环境地址(没有就留空)
   BLUEGATE_ALERT_WEBHOOK=https://你的飞书或钉钉机器人地址(可选)
   ```
   重启生效：`systemctl restart bluegate`

4. **接入生产 Nginx**：
   参考 `deploy/nginx-sidecar.conf` 将 `mirror` 和 `auth_request`（含 `@business_fail_open`）加入你的站点配置，执行 `nginx -t && nginx -s reload`。

5. **在自己电脑安全打开生产控制台（无需开放公网 19090 端口）**：
   ```bash
   ssh -L 19090:127.0.0.1:19090 root@你的服务器IP
   ```
   本地浏览器打开 `http://127.0.0.1:19090`，输入 `BLUEGATE_ADMIN_TOKEN` 即可。

---

### 场景 B：宝塔面板 / OpenResty 环境

1. 先按上面【场景 A】第 1~3 步在宝塔所在服务器后台把 `BlueGate` 跑在 `127.0.0.1:18080`；
2. 登录宝塔面板 -> 左侧 **【网站】** -> 点击目标生产站点的 **【设置】** -> **【配置文件】**；
3. 打开本仓库的 `deploy/baota-openresty-snippet.conf`，把里面的路由片段复制到 `server { ... }` 块中（把示例里的 `127.0.0.1:3000` 改成你站点原本反代的端口），点击保存即可。

---

### 场景 C：Docker / Docker Compose 生产部署

```bash
BLUEGATE_ADMIN_TOKEN="设置强管理密码" \
BLUEGATE_UPSTREAM="http://你的业务容器或内网IP:端口" \
BLUEGATE_STAGING="http://你的测试环境地址(可留空)" \
docker compose -f deploy/docker-compose.prod.yml up -d --build
```
* 容器 `8080` 端口对外提供透传或 Nginx Sidecar 服务；
* 容器 `9090` 控制台默认仅绑定宿主机 `127.0.0.1:9090`，防止公网误暴露，数据自动持久化在 `bluegate_data` 卷中。

---

### 场景 D：Kubernetes (K8s + NGINX Ingress Controller)

1. 构建镜像并推入你的私有镜像仓库：
   ```bash
   docker build -t your-registry/bluegate:v1.0 -f deploy/Dockerfile .
   docker push your-registry/bluegate:v1.0
   ```
2. 编辑 `deploy/k8s/bluegate-k8s-ingress.yaml`，修改镜像名、`BLUEGATE_ADMIN_TOKEN` 以及业务 Service 地址后一键应用：
   ```bash
   kubectl apply -f deploy/k8s/bluegate-k8s-ingress.yaml
   ```
3. 本地查看控制台：
   ```bash
   kubectl port-forward svc/bluegate-svc 19090:9090
   ```

---

### 场景 E：没有 Nginx，直接把 BlueGate 作为独立前置反向代理

如果你的业务前面没有 Nginx，直接让 `BlueGate` 监听对外端口接管流量即可（自带纯流式 0 字节 Body 透传与内部 `Fail-Open` 保护）：

```bash
BLUEGATE_ADMIN_TOKEN="设置强管理密码" \
./bluegate \
  --listen 0.0.0.0:80 \
  --admin  127.0.0.1:9090 \
  --upstream http://127.0.0.1:3000 \
  --data-dir /var/lib/bluegate
```

---

## 6. 命令行参数与环境变量完整速查表

### 命令行启动参数 (`./bluegate --help`)

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--listen` | `:8080` | 透传防护网关 / Nginx Sidecar 监听地址 |
| `--admin` | `127.0.0.1:9090` | 可视化安全控制台监听地址（默认仅绑本地回环保障安全） |
| `--admin-token` | 读取环境变量 | 控制台访问密码（也可通过 `BLUEGATE_ADMIN_TOKEN` 设置） |
| `--upstream` | *留空自动起内置靶场* | **生产必填**：真实后端 Web 业务地址（如 `http://127.0.0.1:3000`） |
| `--staging` | *留空自动起克隆靶场* | 离线红蓝对抗专用测试/克隆环境地址（**严禁填生产库地址**） |
| `--disposition` | `block` | 拦截处置模式：`block`（稳妥静默阻断 404）或 `counter`（主动反制与蜜标溯源沙箱） |
| `--data-dir` | `./data` | 全状态落盘持久化目录（封禁会话、事件、OOB溯源、正常流量库、虚拟补丁、实例密钥） |

### 环境变量

| 环境变量名 | 用途说明 |
| :--- | :--- |
| `BLUEGATE_ADMIN_TOKEN` | 控制台登录与管理 API 鉴权令牌（请求头 `X-BlueGate-Token`） |
| `BLUEGATE_ALERT_WEBHOOK` | 飞书 / 钉钉 / 企业微信 / 通用 SIEM 实时告警 Webhook URL（也可在界面配置） |
| `OPENAI_BASE_URL` | 可选：用于协同合成虚拟补丁的大模型接口地址（如 `https://api.deepseek.com/v1`） |
| `OPENAI_API_KEY` | 可选：大模型 API Key（不配置时默认使用内置确定性对抗收敛引擎） |
| `OPENAI_MODEL` | 可选：模型名称（默认 `deepseek-chat`） |

---

## 7. 进阶 API：导入 Swagger 文档与外部扫描漏洞

除了从镜像流量自动学习 API，你也可以直接通过管理接口导入项目的 OpenAPI/Swagger JSON，或把外部扫描器发现的漏洞直接喂给 `BlueGate` 自动合成 `0.00%` 误报虚拟补丁：

```bash
# 1. 导入项目的 OpenAPI / Swagger JSON 规范预热 API 资产表
curl -X POST http://127.0.0.1:9090/api/discovery/openapi \
  -H "X-BlueGate-Token: 你的管理密码" \
  -H "Content-Type: application/json" \
  --data-binary @openapi.json

# 2. 将外部扫描/渗透发现的薄弱接口导入，自动经 0 误报裁判校验后热加载虚拟补丁
curl -X POST http://127.0.0.1:9090/api/redblue/ingest \
  -H "X-BlueGate-Token: 你的管理密码" \
  -H "Content-Type: application/json" \
  -d '{
    "vuln_category": "PathTraversal",
    "method": "GET",
    "path": "/api/v2/invoices/download",
    "param_name": "filename",
    "target_location": "query",
    "deploy_mode": "shadow"
  }'
```

*(支持类型：`PathTraversal`、`SQLi`、`CmdInjection`、`SSRF`、`UnauthorizedAPI`)*

---

## 8. 项目目录结构

```text
.
├── cmd/bluegate/main.go               # 统一单二进制启动入口
├── deploy/
│   ├── nginx-sidecar.conf             # 标准 Nginx 异步 mirror + Fail-Open 旁路配置
│   ├── baota-openresty-snippet.conf   # 宝塔面板 / OpenResty 站点直接粘贴片段
│   ├── Dockerfile                     # 多阶段静态编译极简容器镜像
│   ├── docker-compose.prod.yml        # Docker Compose 生产编排清单
│   ├── k8s/bluegate-k8s-ingress.yaml  # Kubernetes + NGINX Ingress 生产清单
│   ├── systemd/                       # Linux systemd 服务文件与一键安装脚本
│   ├── build-release.sh               # Linux amd64/arm64 生产安装包构建脚本
│   └── build-portable.sh              # 全平台 (Linux/Mac/Win) 免环境便携包构建脚本
└── internal/
    ├── gateway/                       # 纯流式 0 字节篡改透传网关、Fail-Open 与 Sidecar 接口
    ├── tripwire/                      # 第一道防线：实例密钥加盐的多态动态语境蜜标引擎
    ├── behavior/                      # 第二道防线：旁路 0ms IDOR 越权枚举与 AI 推理脉冲检测
    ├── concurrency/                   # 第二道防线：写接口同会话防并发条件竞争互斥锁
    ├── trajectory/                    # 攻击者完整探索路径图谱还原与 Agent 框架画像分类器
    ├── discovery/                     # 真实业务 API 资产与参数语义自动发现引擎
    ├── redblue/                       # 第三道防线：离线红蓝对抗、4点布尔盲注差分与 0 误报裁判
    ├── vpatch/                        # 多层解码归一化、无锁热加载虚拟补丁引擎与 ModSecurity 导出
    ├── countermeasure/                # 主动反制沙箱：受限槽位慢速流、状态迷宫与 Canary OOB 真 IP 溯源
    ├── notifier/                      # 飞书 / 钉钉 / 企业微信 / Webhook 实时告警卡片推送
    ├── identity/                      # 登录态 Token + 请求头结构多维客户端身份提取
    ├── state/                         # 线程安全内存状态与全量 JSON 落盘持久化存储
    ├── dashboard/                     # 内嵌式实时安全运营 Web 控制台与管理 API
    └── demoapp/                       # 内置安全隔离的模拟业务与离线克隆测试靶场
```
