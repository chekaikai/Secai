export const SEVERITY_MAP = {
  critical: { label: '严重', type: 'danger', color: '#c45656' },
  high: { label: '高危', type: 'danger', color: '#e6a23c' },
  medium: { label: '中危', type: 'warning', color: '#e6a23c' },
  low: { label: '低危', type: 'info', color: '#909399' },
  info: { label: '提示', type: 'info', color: '#b1b3b8' }
}

export const VULN_STATUS_MAP = {
  open: { label: '待确认', type: 'danger' },
  confirmed: { label: '已确认', type: 'warning' },
  fixing: { label: '整改中', type: 'primary' },
  verified: { label: '待复测', type: 'warning' },
  fixed: { label: '已修复', type: 'success' },
  closed: { label: '已关闭', type: 'info' }
}

export const TASK_STATUS_MAP = {
  pending: { label: '待执行', type: 'info' },
  queued: { label: '排队中', type: 'info' },
  running: { label: '扫描中', type: 'primary' },
  success: { label: '成功', type: 'success' },
  failed: { label: '失败', type: 'danger' },
  stopped: { label: '已停止', type: 'warning' }
}

export const CONTROL_STATUS_MAP = {
  未检查: { label: '未检查', type: 'info' },
  检查中: { label: '检查中', type: 'primary' },
  符合: { label: '符合', type: 'success' },
  部分符合: { label: '部分符合', type: 'warning' },
  不符合: { label: '不符合', type: 'danger' },
  不适用: { label: '不适用', type: 'info' },
  待人工确认: { label: '待人工确认', type: 'warning' }
}

export function severityLabel(s) {
  return SEVERITY_MAP[s]?.label || s || '-'
}

export function severityType(s) {
  return SEVERITY_MAP[s]?.type || 'info'
}

export function formatDate(v) {
  return v || '-'
}
