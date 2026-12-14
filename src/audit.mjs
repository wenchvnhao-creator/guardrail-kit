/**
 * 审计：每次门禁判定追加一行 JSONL 到 `<root>/var/audit/guard-YYYYMMDD.jsonl`。
 *
 * 纪律：
 *   · 只写 var/，不碰业务文件；
 *   · 不写完整命令，只写摘要（摘要里口令/令牌/HEX 与路径 PII 都已打码）；
 *   · 审计失败**永不抛异常**——不能因为日志写不了就让工具调用失败。
 */

import { appendFileSync, existsSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { auditDir } from './state.mjs'

function pad(n) {
  return String(n).padStart(2, '0')
}

let auditSink = null

/**
 * 注入审计回调：网关/平台接管落库时使用；传 null 恢复默认「写本地 JSONL」。
 * 回调抛异常时 audit() 返回 false，但绝不向上抛（与文件审计同一纪律）。
 */
export function setAuditSink(fn) {
  auditSink = typeof fn === 'function' ? fn : null
  return auditSink
}

export function auditFile(now = new Date()) {
  const day = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}`
  return join(auditDir(), `guard-${day}.jsonl`)
}

/** @returns {boolean} 是否落盘（或交给外部 sink）成功。 */
export function audit(rec) {
  const record = { ts: new Date().toISOString(), ...rec }
  if (auditSink) {
    try {
      auditSink(record)
      return true
    } catch {
      return false
    }
  }
  try {
    const dir = auditDir()
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true })
    appendFileSync(auditFile(), `${JSON.stringify(record)}\n`, 'utf8')
    return true
  } catch {
    return false
  }
}

/** 尽力从 exec 上取会话 id；形状不确定时返回 undefined，不报错。 */
export function sessionIdOf(exec) {
  try {
    const agent = exec && exec.agent
    const id =
      agent && (agent.id || (agent.session && agent.session.id) || (agent.session && agent.session.header && agent.session.header.id))
    return typeof id === 'string' ? id : undefined
  } catch {
    return undefined
  }
}
