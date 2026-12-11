import request from './request'

export const listUsers = params => request.get('/system/users', { params })
export const createUser = data => request.post('/system/users', data)
export const updateUser = (id, data) => request.put(`/system/users/${id}`, data)
export const resetPassword = id => request.post(`/system/users/${id}/reset-password`)

export const listRoles = () => request.get('/system/roles')
export const createRole = data => request.post('/system/roles', data)
export const listPermissions = () => request.get('/system/permissions')

export const listAuditLogs = params => request.get('/system/audit-logs', { params })

export const listAiModels = () => request.get('/system/ai-models')
export const createAiModel = data => request.post('/system/ai-models', data)
export const updateAiModel = (id, data) => request.put(`/system/ai-models/${id}`, data)
export const toggleAiModel = (id, enabled) => request.put(`/system/ai-models/${id}/toggle`, null, { params: { enabled } })
export const testAiModel = id => request.post(`/system/ai-models/${id}/test`)

// P2：部门 / 参数 / 插件 / 知识库 / 备份
export const listDepartments = () => request.get('/system/departments')
export const createDepartment = data => request.post('/system/departments', data)
export const deleteDepartment = id => request.delete(`/system/departments/${id}`)

export const listConfigs = () => request.get('/system/configs')
export const upsertConfig = data => request.post('/system/configs', data)
export const deleteConfig = id => request.delete(`/system/configs/${id}`)

export const listEngines = () => request.get('/system/engines')
export const toggleEngine = (id, enabled) => request.put(`/system/engines/${id}/toggle`, null, { params: { enabled } })
export const refreshEngines = () => request.post('/system/engines/refresh')

export const listKnowledge = params => request.get('/system/knowledge', { params })
export const createKnowledge = data => request.post('/system/knowledge', data)
export const updateKnowledge = (id, data) => request.put(`/system/knowledge/${id}`, data)
export const deleteKnowledge = id => request.delete(`/system/knowledge/${id}`)

export const backupData = () => request.get('/system/backup')
export const restoreData = data => request.post('/system/backup/restore', data)
