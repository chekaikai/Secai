import request from './request'

export const listScans = params => request.get('/scans', { params })
export const getScan = id => request.get(`/scans/${id}`)
export const createScan = data => request.post('/scans', data)
export const deleteScan = id => request.delete(`/scans/${id}`)
export const startScan = id => request.post(`/scans/${id}/start`)
export const stopScan = id => request.post(`/scans/${id}/stop`)
export const getScanProgress = id => request.get(`/scans/${id}/progress`)
export const getScanResults = id => request.get(`/scans/${id}/results`)
export const listEngines = () => request.get('/scans/engines/list')
export const listPolicies = () => request.get('/scans/policies/list')
export const createPolicy = data => request.post('/scans/policies', data)
