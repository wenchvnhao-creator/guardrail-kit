# guardrail-kit

[English](README.en.md) | **中文**

![ci](https://github.com/wenchvnhao-creator/guardrail-kit/actions/workflows/ci.yml/badge.svg) ![license](https://img.shields.io/badge/license-Apache--2.0-blue) ![node](https://img.shields.io/badge/node-18%2B-brightgreen) ![deps](https://img.shields.io/badge/dependencies-0-brightgreen) ![eval](https://img.shields.io/badge/eval-21%2F21-brightgreen)

> 给 agent 的工具调用装一道**可审计的门禁**：声明式规则、dry-run 先行、拒绝理由可行动、规则自己出错也按拒绝处理。

不是又一个"安全提示词"，而是把红线做成机制：**agent 走到那一步时，不是被劝"别做"，而是做不到。**

## 60 秒看效果（不需要 DSH）

```bash
# 默认 dry-run：只提示、不拦
node bin/guardrail.mjs check --tool bash --command "mysql -e 'drop table t'"
# · dry-run：本会拦截：已拦截（G1 生产库 DDL）… DDL 不可回滚，请改为：出文本方案 → 备份 → 审批 → 人工执行 → 验证。

# 加 --enforce 才真拦（退出码 1）
node bin/guardrail.mjs check --tool bash --command "curl https://example.com" --enforce; echo $?
```

退出码：0 放行 / 1 拦截 / 2 用法错误——**看退出码，不看输出里的对勾**。

## 规则（8 条基线）

| # | 规则 | 动作 | 说明 |
|---|---|---|---|
| G1 | 生产库 DDL | deny | `ALTER/DROP/TRUNCATE/RENAME` 不可回滚，出方案即可，不执行 |
| G2 | 无 WHERE 的 UPDATE/DELETE | deny | 全表改写误伤不可控 |
| G3 | 读取凭据文件 | deny | 读进上下文即等于发给模型服务 |
| G4 | 出网命令 | deny | 白名单在 `state/allow-hosts.txt` |
| G5 | 越界写受保护目录 | deny | 名单在 `state/protected-paths.json` |
| G7 | 带 WHERE 的 DML | **ask** | 可执行，但需人工批准 |
| G8 | 冻结期变更生产服务器 | deny | `phase=freeze` 时生效 |
| G9 | **PII 编进路径** | deny | `ls`/`find` 输出本身就是泄露；证据整段掩码 |

两个容易被忽略、但决定成败的判定细节：

1. **"到库"才算数**：`grep "delete from" docs/` 不会被误伤；只有出现 `pymysql`/`cursor.execute(`/`mysql -` 这类执行信号才判 SQL 规则。
2. **"先出预案"的通道必须畅通**：工具名里带 `prepare`/`plan`/`preview`/`dry-run` 的一律跳过 SQL 规则——拦它就是自断预案能力。

## 状态与配置（都在 `state/`）

| 文件 | 作用 | 缺省行为 |
|---|---|---|
| `mode.json` | `{"mode":"dry-run"｜"enforce","phase":"normal"｜"freeze"}` | 缺失 → dry-run；**解析失败 → enforce**（状态判不准 ≠ 门禁失效） |
| `allow-hosts.txt` | G4 白名单，一行一个主机 token | 空名单 = 全部拦 |
| `protected-paths.json` | G5 的 `protect` / `allow` 名单 | 空名单 = 不拦 G5 |

改完**无需重启**：插件用 3 秒 TTL 读状态（`GUARDRAIL_TTL_MS` 可调），因为"改配置要重启"会把最高风险的动作变成日常操作。

## 接到 DSH（三个扩展点）

```js
// 插件入口示意（完整实现见 src/plugin.mjs）
export const name = 'guardrail-kit'
export const inject = ['tools']

export function apply(ctx) {
  ctx.tools.guard(fn)                 // ① deny：单调终局，下游不可撤销
  ctx.on('tools/pre-execute', fn)     // ② ask：人工可放行；策略 never 时自动退化为拒绝
  ctx.on('tools/result', fn)          // ③ 只读观测：拦停后模型收到什么也留痕
}
```

为什么 deny 要用 `guard` 而不是都塞进 `pre-execute`：`pre-execute` 是可重排的 allow/deny/ask 闸门，而 `guard` 在它之后追加**单调**策略——所谓红线，要的就是"不可撤销"。

> ⚠️ 本仓库在 DSH 之外完成单测与 CLI 验证；**插件挂载需要在你的 DSH 环境里实际接一次**（状态目录、preset 接线方式按你的安装配置）。挂载失败时插件会主动 abstain 并写审计，不会把会话拖挂。

## PII 编进路径（G9）

内容扫描器永远够不到"姓名/证件号被编进目录名"这类泄露。本规则检查**每一段路径**，命中时**整段掩码**，绝不回显。判定用例在 `fixtures/pii-path.json`，可与任意语言的实现共享（例如 Python 侧扫描器）：

```json
{ "path": "repo/.git/objects/17923455942ab3f...", "expect": false,
  "why": "git 哈希里的 11 位数字，边界必须按十六进制而不是数字" }
```

## MCP（可选）

`bin/mcp-guardrail.mjs` 是 MCP stdio 服务器，把一个工具 `guardrail_check` 暴露给任意 MCP 客户端：

```json
{ "mcpServers": { "guardrail": { "command": "node",
    "args": ["/绝对路径/guardrail-kit/bin/mcp-guardrail.mjs"] } } }
```

agent 在真正调用危险工具前先问一句：

```json
{ "tool": "bash", "arguments": { "command": "mysql -e 'drop table t'" } }
→ {"action":"deny","rule":"G1","why":"生产 DDL 不可回滚…","enforced":false,"mode":"dry-run"}
```

返回 `action: allow | ask | deny` 与命中规则；`enforced` 表示当前模式是否真的会拦（默认 dry-run 只记录）。
判定与审计走同一套规则表和 `state/`，适配层不另写规则。stdout 只输出 JSON-RPC，日志走 stderr。

## 可验证性：自带评测

```bash
node bin/guardrail.mjs eval
# guardrail 评测：21/21 通过｜漏拦 0｜误拦 0｜其它不符 0
```

语料在 `fixtures/rules-corpus.json`，每条声明 **期望判定**（deny / ask / allow）与原因，覆盖：

- 8 条规则的正例（DDL、无 WHERE、凭据、出网、越界写、冻结期、PII 路径…）；
- **误报反例**：`grep "delete from"`、git 哈希、日期戳、普通源码写入；
- **通道例外**：`prepare` 工具必须放行；
- 冻结期 / 非冻结期两种阶段。

有任一「漏拦 / 误拦 / 结果不符」即退出码 1。另有一份 `node bin/guardrail.mjs fixtures` 专测路径 PII（7 条，含十六进制哈希反例），可与 Python 侧共享。

## 第三方依赖

运行时**零第三方依赖**（只用 `node:` 内建）；无构建步骤、可直接 diff。

## 诚实边界（别把它当沙箱）

- 它拦的是**工具调用**，不是网络连接；文件沙箱看不见 TCP。
- 已知绕过：把 DDL 拆进变量再执行、base64 解码后 `sh`、用 `python -c` 读文件——规则看字面量，不看求值结果。
- 已知误伤：命令里出现 `curl` 字样但并未执行会被拦；先在 dry-run 下看审计、按规则统计命中量再切 enforce。
- `tools/result` 是只读观测，**不能改**结果内容；所以"把结果里的 PII 打码"不在本插件能力内。
- 规则表是基线，不覆盖你的全部业务红线；加规则请同时补 selftest。

## 和 receipt 的关系

配套的执行侧工具：[receipt](https://github.com/wenchvnhao-creator/receipt)（危险命令的四道闸门 + 回执/台账）。

- `receipt` 管**执行侧**：危险命令跑之前要预检/备份，跑完要回读，产出回执与台账；
- `guardrail-kit` 管**agent 侧**：agent 想动工具时先过门禁，命中就拒绝或询问。
- 两者共享同一套证据语汇（规则编号、拒绝理由、审计/回执），可以拼成"agent 被拦 → 人用 receipt 执行 → 回执入账"。

## 变更记录

- **v0.1.7**：新增 `setAuditSink()` 可插拔审计回调（网关接管落库，默认仍写本地 JSONL）；版本 0.1.7。
- **v0.1.6**：新增可选 MCP stdio 适配器（`guardrail_check`），6 条协议/判定测试；版本 0.1.6。
- **v0.1.5**：首屏写明适用范围（DSH 插件形态）；版本 0.1.5。
- **v0.1.2**：`--version`；README 英文摘要；包版本与 `KIT_VERSION` 同步。
- **v0.1.1**：自带评测（21 条判定语料）+ CI。
- **v0.1.0**：从一套跑过真实运维的门禁实现提炼；8 条规则 + PII-in-path + 审计 + CLI。

## 自测

```bash
node --test test/*.test.mjs     # 30 条：规则、PII 路径、CLI、fail-closed
node bin/guardrail.mjs eval     # 21 条规则判定语料（含误报反例）
node bin/guardrail.mjs fixtures # 7 条路径 PII 用例
```

## 许可证

Apache-2.0（见 `LICENSE`）。
