/**
 * PII 编进路径的检测（与 receipt 的 Python 规则同源，用 fixtures 保证两边判定一致）。
 *
 * 为什么需要它：内容扫描器扫的是文件内容，而这类泄露在**路径**里——
 * `人工复核/<姓名>_<18位证件号>_L3/`。任何 ls / find / 清单输出本身就是泄露。
 *
 * 两条纪律：
 *   1. 检查**每一段路径**，不只文件名；
 *   2. 命中时**整段掩码**，绝不回显姓名/证件号。
 *
 * ⚠️ 边界必须是「非十六进制」而不是「非数字」：
 *    git 对象名是 40 位十六进制，其中随机出现 11 位连续数字是正常现象，
 *    用 (?<!\d) 会把哈希前缀误判成手机号。
 */

const ID_RE = /(?<![0-9A-Fa-f])(\d{17}[\dXx])(?![0-9A-Fa-f])/
const PHONE_RE = /(?<![0-9A-Fa-f])(1[3-9]\d{9})(?![0-9A-Fa-f])/

/** 返回命中类型列表（不含值）。 */
export function findPiiInPath(rawPath) {
  const kinds = []
  const text = String(rawPath || '')
  if (!text) return kinds
  for (const comp of text.split(/[\\/]/)) {
    if (ID_RE.test(comp)) kinds.push('id-card')
    else if (PHONE_RE.test(comp)) kinds.push('phone')
  }
  return kinds
}

function maskId(value) {
  return `${value.slice(0, 4)}${'*'.repeat(10)}${value.slice(-3)}`
}

function maskPhone(value) {
  return `${value.slice(0, 3)}${'*'.repeat(4)}${value.slice(-4)}`
}

/** 把命中 PII 的整个路径段替换成掩码标记，保留少量弱标识用于定位。 */
export function maskPath(rawPath) {
  const text = String(rawPath || '')
  if (!text) return text
  const sep = text.includes('\\') ? '\\' : '/'
  return text
    .split(/[\\/]/)
    .map((comp) => {
      const id = comp.match(ID_RE)
      if (id) return `<masked:${maskId(id[1])}>`
      const phone = comp.match(PHONE_RE)
      if (phone) return `<masked:${maskPhone(phone[1])}>`
      return comp
    })
    .join(sep)
}
