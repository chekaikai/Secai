import request from './request'

export const listProjects = params => request.get('/compliance/projects', { params })
export const listTemplates = () => request.get('/compliance/templates')
export const createProject = data => request.post('/compliance/projects', data)
export const deleteProject = id => request.delete(`/compliance/projects/${id}`)
export const getProject = id => request.get(`/compliance/projects/${id}`)
export const listControls = (id, params) => request.get(`/compliance/projects/${id}/controls`, { params })
export const updateControl = (id, data) => request.put(`/compliance/controls/${id}`, data)
export const deleteControl = id => request.delete(`/compliance/controls/${id}`)
export const autoCheckControl = id => request.post(`/compliance/controls/${id}/auto-check`)
export const uploadEvidence = (formData) =>
  request.post('/compliance/evidence', formData, {
    headers: { 'Content-Type': 'multipart/form-data' }
  })
export const gapAnalysis = id => request.get(`/compliance/projects/${id}/gap-analysis`)
export const analyzeProject = id => request.post(`/compliance/projects/${id}/analyze`)
