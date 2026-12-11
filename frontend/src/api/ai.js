import request from './request'

export const listAiModels = () => request.get('/ai/models')
export const chat = (question, modelId) =>
  request.post('/ai/chat', modelId ? { question, model_id: modelId } : { question }, { timeout: 120000 })
export const analyzeBaseline = configText =>
  request.post('/ai/baseline/analyze', { config_text: configText })
export const correlationAnalyze = input =>
  request.post('/ai/correlation/analyze', { input }, { timeout: 120000 })
