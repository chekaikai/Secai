import request from './request'

export const listCve = params => request.get('/cve', { params })
export const cveStats = () => request.get('/cve/stats')
export const getCve = id => request.get(`/cve/${id}`)
export const syncCve = (mode, extra = {}) =>
  request.post('/cve/sync', null, { params: { mode, ...extra }, timeout: 600000 })

// 同步源管理（NVD / 国内镜像 / 企业漏洞库）
export const listCveSources = () => request.get('/cve/sources')
export const createCveSource = data => request.post('/cve/sources', data)
export const updateCveSource = (id, data) => request.put(`/cve/sources/${id}`, data)
export const deleteCveSource = id => request.delete(`/cve/sources/${id}`)
export const testCveSource = id => request.post(`/cve/sources/${id}/test`)
export const syncCveSource = (id, mode, extra = {}) =>
  request.post(`/cve/sources/${id}/sync`, null, { params: { mode, ...extra }, timeout: 900000 })
