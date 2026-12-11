import request from './request'

export const listReports = params => request.get('/reports', { params })
export const createReport = data => request.post('/reports', data)
export const getReport = id => request.get(`/reports/${id}`)
export const downloadReport = id => request.get(`/reports/${id}/download`, { responseType: 'blob' })
export const deleteReport = id => request.delete(`/reports/${id}`)
