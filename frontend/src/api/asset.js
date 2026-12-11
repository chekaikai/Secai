import request from './request'

export const listAssets = params => request.get('/assets', { params })
export const getAsset = id => request.get(`/assets/${id}`)
export const createAsset = data => request.post('/assets', data)
export const updateAsset = (id, data) => request.put(`/assets/${id}`, data)
export const deleteAsset = id => request.delete(`/assets/${id}`)
export const batchImport = data => request.post('/assets/batch-import', data)
export const checkAsset = id => request.post(`/assets/${id}/check`)
