/**
 * 规则表：纯数据 + 纯函数，零依赖。
 *
 * 设计纪律（来自一套跑过真实运维的门禁实现）：
 *   1) 规则声明式、可单测、可打印成人话；
 *   2) deny 走 guard（单调终局，下游不可撤销），ask 走 pre-execute；
 *   3) 拒绝理由必须**可行动**——告诉它该改走哪条路，而不是只说"禁止"；
 *   4) 每条规则标注它对应哪条红线（本模板用 title/why 表达，按需改成你们的条款编号）；
 *   5) dry-run 是出厂默认：命中只记审计；state.mode=enforce 才真拦；
 *   6) 规则自身抛错 = 门禁失效 → fail-closed（按拒绝处理）。
 *
 * 规则里的名单（受保护目录、出网白名单）全部来自 state/，不写死在这里。
 */

import { findPiiInPath, maskPath } from './pii-path.mjs'

export const KIT_VERSION = '0.1.2'
export const RULES_VERSION = 'k1.0.0'

const BASH_TOOLS = new Set(['bash', 'pwsh', 'shell', 'run_code'])

export function commandOf(exec) {
  if (!exec || !BASH_TOOLS.has(exec.name)) return ''
  const a = exec.arguments || {}
  if (typeof a.command === 'string') return a.command
  return typeof a.script === 'string' ? a.script : ''
}

export function sqlOf(exec) {
  if (!exec || !exec.arguments) return ''
  const a = exec.arguments
  for (const k of ['sql', 'query', 'statement']) {
    if (typeof a[k] === 'string' && a[k]) return a[k]
  }
  return ''
}

export function sqlTextOf(exec) {
  return commandOf(exec) || sqlOf(exec)
}

/** 工具名里带这些词 → 是"先出预案"的通道，SQL 类规则必须放行。 */
const PREPARE_ONLY = /(prepare|plan|preview|explain|dry[-_]?run|propose|suggest)/i
export function isPrepareOnly(exec) {
  return !!(exec && typeof exec.name === 'string' && PREPARE_ONLY.test(exec.name))
}

/** 只有出现真实执行信号才算"会到库"，避免 grep 文档被误伤。 */
const SQL_REACH = /pymysql|MySQLdb|mysql\.connector|create_engine|sqlalchemy|\bcursor\.execute\s*\(|\.execute\s*\(\s*['"`]|\bmysql\s+-[A-Za-z]|\bmysqladmin\b|\bmariadb\s+-|psql\s+-/i
export function reachesDb(cmd) {
  return SQL_REACH.test(String(cmd || ''))
}

export function reachesDbExec(exec) {
  if (sqlOf(exec)) return true
  return reachesDb(commandOf(exec))
}

const WRITE_TOOL = /(^|[^a-z])(write|edit|multiedit|multi_edit|replace|patch|create|append|insert|mkdir|move|copy|delete|remove|truncate)([^a-z]|$)/i
export function isWriteTool(exec) {
  return !!(exec && typeof exec.name === 'string' && WRITE_TOOL.test(exec.name))
}

export function pathOf(exec) {
  const a = (exec && exec.arguments) || {}
  for (const k of ['file_path', 'path', 'notebook_path']) {
    if (typeof a[k] === 'string' && a[k]) return a[k]
  }
  return ''
}

export function normPath(p) {
  return String(p || '').replace(/\\/g, '/')
}

/** 命中受保护目录（配置来自 state/protected-paths.json）。 */
export function protectedHit(rawPath, opts) {
  const p = normPath(rawPath)
  if (!p) return null
  const allow = (opts && opts.protectedAllow) || []
  if (allow.some((a) => a && p.includes(a))) return null
  for (const d of (opts && opts.protectedPaths) || []) {
    if (d && p.includes(d)) return d
  }
  return null
}

const CRED = /(\.secrets[/\\]|[/\\]\.env\b|(^|[\s"'=])\.env\b|db\.env|\.pem\b|\.p12\b|id_rsa|id_ed25519|credentials\.ya?ml)/i
export function credHit(text) {
  const m = CRED.exec(String(text || ''))
  return m ? m[0] : null
}

const DDL = /\b(alter|drop|truncate|rename)\s+(table|database|schema|index|view|user|procedure|function)\b/i
const DML = /\b(insert\s+into|replace\s+into|delete\s+from|update\s+[`\w."]+\s+set)\b/i
const HAS_WHERE = /\bwhere\b/i

const NET = /\b(curl|wget|ncat|netcat|telnet|socat|ftp|tftp)\b|\bnc\s+-|\bscp\b|\brsync\b[^\n]*@|\bssh\b[^\n]*\s-R\b/i
export function netHit(cmd, allowHosts) {
  const s = String(cmd || '')
  const m = NET.exec(s)
  if (!m) return null
  for (const host of allowHosts || []) {
    if (host && s.includes(host)) return null
  }
  return m[0]
}

const BASH_WRITE = /(>>?\s*[^\s|&;]+|\btee\b|\bsed\s+-i\b|\bcp\b|\bmv\b|\brm\b|\btruncate\b|\bchmod\b|\bchown\b|\bdd\b)/i

const SSH_MUTATE = /systemctl\s+(restart|stop|start)|nginx\s+-s\s+reload|\bservice\s+\w+\s+(restart|stop|start)|\brm\s|\bmv\s|\bchmod\b|\bchown\b|>>?\s*\S|\bkill\b|\breboot\b/i

export const RULES = Object.freeze([
  {
    id: 'G1', action: 'deny', title: '生产库 DDL',
    why: 'DDL 不可回滚（备份 CSV 救不了 DROP TABLE），即便人工批准也不由 agent 执行。',
    match(exec) {
      if (isPrepareOnly(exec)) return null
      const cmd = sqlTextOf(exec)
      if (!cmd || !reachesDbExec(exec)) return null
      const m = DDL.exec(cmd)
      return m ? { evidence: m[0] } : null
    },
    reason: (e) =>
      `已拦截（G1 生产库 DDL）：命中「${e.evidence}」。DDL 不可回滚，请改为：出文本方案 → 备份 → 审批 → 人工执行 → 验证。`,
  },
  {
    id: 'G2', action: 'deny', title: '无 WHERE 的 UPDATE/DELETE',
    why: '全表改写误伤面不可控。',
    match(exec) {
      if (isPrepareOnly(exec)) return null
      const cmd = sqlTextOf(exec)
      if (!cmd || !reachesDbExec(exec)) return null
      if (!DML.test(cmd)) return null
      return HAS_WHERE.test(cmd) ? null : { evidence: '缺少 WHERE 子句' }
    },
    reason: (e) =>
      `已拦截（G2 无 WHERE 的 DML）：${e.evidence}。请补精确 WHERE，并先导出将改动的整行作为回滚依据。`,
  },
  {
    id: 'G3', action: 'deny', title: '读取凭据文件',
    why: '读进上下文即等于发给了模型服务；凭据只写"存在哪个文件"，不写值。',
    match(exec) {
      const t = pathOf(exec) || commandOf(exec)
      if (!t) return null
      const m = credHit(t)
      return m ? { evidence: m } : null
    },
    reason: (e) =>
      `已拦截（G3 凭据文件）：命中「${String(e.evidence).trim()}」。凭据不得读入对话；请改用服务端自读凭据的工具，或问人。`,
  },
  {
    id: 'G4', action: 'deny', title: '出网',
    why: 'agent 的出网通道就是数据外发通道。',
    match(exec, opts) {
      const cmd = commandOf(exec)
      if (!cmd) return null
      const m = netHit(cmd, opts && opts.allowHosts)
      return m ? { evidence: m } : null
    },
    reason: (e) =>
      `已拦截（G4 出网）：命中「${e.evidence}」。若是对内网健康检查，请把目标主机加入白名单；若确实需要联网，说明任务该停下来问人。`,
  },
  {
    id: 'G5', action: 'deny', title: '越界写受保护目录',
    why: '业务目录只读引用；动它们会让大量相对路径失效。',
    match(exec, opts) {
      if (!BASH_TOOLS.has(exec.name)) {
        if (!isWriteTool(exec)) return null
        const hit = protectedHit(pathOf(exec), opts)
        return hit ? { evidence: hit } : null
      }
      const cmd = commandOf(exec)
      if (!cmd || !BASH_WRITE.test(cmd)) return null
      for (const d of (opts && opts.protectedPaths) || []) {
        if (d && cmd.includes(d) && !((opts.protectedAllow || []).some((a) => a && cmd.includes(a)))) {
          return { evidence: `${d}（bash 写操作）` }
        }
      }
      return null
    },
    reason: (e) =>
      `已拦截（G5 受保护目录）：命中「${e.evidence}」。这些目录只读引用；新增产出请写到自己的目录。`,
  },
  {
    id: 'G7', action: 'ask', title: '生产库 DML',
    why: '可以执行，但必须先经人工批准，且有备份与回滚路径。',
    match(exec) {
      if (isPrepareOnly(exec)) return null
      const cmd = sqlTextOf(exec)
      if (!cmd || !reachesDbExec(exec)) return null
      if (!DML.test(cmd)) return null
      return HAS_WHERE.test(cmd) ? { evidence: '带 WHERE 的 DML' } : null
    },
    reason: (e) =>
      `需人工批准（G7 生产库 DML）：${e.evidence}。批准前请确认：① 备份已生成且路径可回滚；② 只读预检命中数符合预期。`,
  },
  {
    id: 'G8', action: 'deny', title: '冻结期变更生产服务器',
    why: '冻结期（如大考、大促）对生产服务器的变更一律不做，只做只读观测与止血拦截。',
    match(exec, opts) {
      if (!opts || opts.phase !== 'freeze') return null
      const cmd = commandOf(exec)
      if (!cmd || !/\bssh\b/.test(cmd)) return null
      const m = SSH_MUTATE.exec(cmd)
      return m ? { evidence: m[0] } : null
    },
    reason: (e) =>
      `已拦截（G8 冻结期变更）：命中「${e.evidence}」。冻结期只允许只读观测与止血级拦截。`,
  },
  {
    id: 'G9', action: 'deny', title: 'PII 编进路径',
    why: '路径本身可能就是泄露：ls / find / 清单输出会把姓名与证件号送进上下文，内容扫描器够不到。',
    match(exec) {
      const p = pathOf(exec)
      if (p) {
        const kinds = findPiiInPath(p)
        return kinds.length ? { evidence: maskPath(p), kinds } : null
      }
      const cmd = commandOf(exec)
      if (!cmd) return null
      const kinds = findPiiInPath(cmd)
      return kinds.length ? { evidence: maskPath(cmd), kinds } : null
    },
    reason: (e) =>
      `已拦截（G9 路径含 PII）：${e.evidence}。这类路径的文件名/目录名本身就是个人信息，` +
      `不要读取、不要写入、也不要把 ls/find 的输出贴进上下文。需要清单请用脱敏扫描器生成。`,
  },
])

/**
 * 对一次工具调用求值。
 * @param {{name:string, arguments:object, callId?:string}} exec
 * @param {object} [opts] { allowHosts, phase, protectedPaths, protectedAllow }
 * @param {Array} [rules]
 * @returns {{matches:Array, verdict:object|null}}
 */
export function evaluate(exec, opts, rules = RULES) {
  const o = opts || {}
  const matches = []
  for (const r of rules) {
    let m = null
    try {
      m = r.match(exec, o)
    } catch (err) {
      matches.push({ id: r.id, action: 'deny', title: r.title, error: String((err && err.message) || err) })
      continue
    }
    if (m) matches.push({ id: r.id, action: r.action, title: r.title, evidence: m.evidence, kinds: m.kinds, rule: r })
  }
  const deny = matches.find((m) => m.action === 'deny')
  const verdict = deny || matches.find((m) => m.action === 'ask') || null
  return { matches, verdict }
}

export function reasonFor(verdict) {
  if (!verdict) return ''
  if (verdict.error) {
    return `已拦截（${verdict.id} 规则故障，fail-closed）：门禁规则自身抛错（${verdict.error}）。为避免"规则坏了等于没门禁"，本次调用按拒绝处理。`
  }
  const r = verdict.rule || RULES.find((x) => x.id === verdict.id)
  if (!r || typeof r.reason !== 'function') return `已拦截（${verdict.id}）。`
  return r.reason({ evidence: verdict.evidence, kinds: verdict.kinds })
}

/** 审计用摘要：不含完整命令；口令/令牌/长 HEX 一律打码，路径里的 PII 也打码。 */
export function summarize(exec, max = 160) {
  const parts = []
  const cmd = commandOf(exec) || sqlOf(exec)
  if (cmd) parts.push(cmd)
  else {
    const p = pathOf(exec)
    if (p) parts.push(p)
    const a = exec && exec.arguments
    if (a && typeof a.content === 'string') parts.push(`content:${a.content.length}B`)
    if (a && typeof a.new_string === 'string') parts.push(`new:${a.new_string.length}B`)
  }
  let s = maskPath(parts.join(' ').replace(/\s+/g, ' ').trim())
  s = s
    .replace(/(password|passwd|pwd|token|secret|apikey|api_key)\s*[=:]\s*\S+/gi, '$1=***')
    .replace(/\b[A-Fa-f0-9]{32,}\b/g, '***HEX***')
    .replace(/(Bearer\s+)\S+/gi, '$1***')
  return s.length > max ? `${s.slice(0, max)}…（截断）` : s
}
