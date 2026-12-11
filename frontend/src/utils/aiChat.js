// AI 会话与文本处理公共逻辑：AI 助手页、大屏 AI 面板共用

export const WELCOME_TEXT = '你好，我是 SecAI 安全助手。可以为你解答漏洞修复、等保合规、安全基线加固等问题。可在右上角切换大模型。'

export function welcomeMessage() {
  return { role: 'assistant', content: WELCOME_TEXT, meta: '内置规则引擎（离线）' }
}

export function newSessionId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6)
}

export function newAiSession(messages) {
  return {
    id: newSessionId(),
    title: '新会话',
    updatedAt: Date.now(),
    messages: messages && messages.length ? messages : [welcomeMessage()]
  }
}

function sessionStorageKey(username) {
  return `secai_ai_sessions_${username || 'guest'}`
}

export function loadSessionStore(username) {
  try {
    const data = JSON.parse(localStorage.getItem(sessionStorageKey(username)) || 'null')
    if (data && Array.isArray(data.sessions)) {
      return { sessions: data.sessions, currentId: data.currentId || '' }
    }
  } catch (e) { /* 忽略损坏数据 */ }
  return { sessions: [], currentId: '' }
}

export function saveSessionStore(username, sessions, currentId) {
  try {
    localStorage.setItem(sessionStorageKey(username), JSON.stringify({ sessions, currentId }))
  } catch (e) { /* 存储不可用时忽略 */ }
}

// 兼容模型误返回的结构化 JSON，转成可读文本展示
export function readableAiText(content) {
  const text = String(content == null ? '' : content).trim()
  if (!text.startsWith('{')) return content
  let data
  try {
    data = JSON.parse(text)
  } catch (e) {
    return content
  }
  if (!data || typeof data !== 'object') return content
  const parts = []
  const push = (label, val) => {
    if (typeof val === 'string' && val.trim()) parts.push(label ? `${label}：${val}` : val)
  }
  push('', data.summary)
  push('', data.answer)
  push('', data.content)
  push('风险等级', data.risk_label)
  push('优先级', data.priority)
  push('影响', data.impact)
  push('攻击路径', data.attack_analysis)
  push('修复建议', data.solution)
  if (Array.isArray(data.fix_steps) && data.fix_steps.length) {
    const lines = data.fix_steps.map((s, i) => {
      const t = typeof s === 'string' ? s : [s.action, s.command].filter(Boolean).join('；')
      return t ? `${i + 1}. ${t}` : ''
    }).filter(Boolean)
    if (lines.length) parts.push(`修复步骤：\n${lines.join('\n')}`)
  }
  if (Array.isArray(data.verification_needed) && data.verification_needed.length) {
    parts.push(`验证建议：\n${data.verification_needed.map(v => `- ${v}`).join('\n')}`)
  }
  return parts.length ? parts.join('\n\n') : content
}

export function aiToText(value) {
  if (value == null) return ''
  if (typeof value === 'string') return readableAiText(value)
  if (typeof value === 'object') {
    return Object.keys(value).length ? readableAiText(JSON.stringify(value)) : ''
  }
  return String(value)
}
