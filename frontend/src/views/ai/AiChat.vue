<template>
  <div class="ai-page">
    <el-card shadow="never" class="chat-card">
      <template #header>
        <div class="chat-header">
          <span><el-icon><ChatDotRound /></el-icon> AI 安全助手</span>
          <div class="header-actions">
            <div class="model-bar">
              <span class="model-label">当前模型</span>
              <el-select v-model="currentModelId" style="width: 220px" @change="onModelChange">
                <el-option v-for="m in models" :key="m.id" :value="m.id"
                           :label="`${m.name}${m.is_default ? '（默认）' : ''}${m.enabled ? '' : '（已停用）'}`"
                           :disabled="!m.enabled">
                  <div class="model-option">
                    <span>{{ m.name }}{{ m.is_default ? '（默认）' : '' }}</span>
                    <el-switch v-if="m.model_type !== 'rule_engine'" :model-value="m.enabled" size="small"
                               style="margin-left: auto" @click.stop
                               @change="v => toggleModel(m, v)" />
                  </div>
                </el-option>
              </el-select>
              <el-tag size="small" :type="currentModelTag">{{ currentModelTypeLabel }}</el-tag>
            </div>
            <el-dropdown trigger="click" :disabled="sending" @command="switchSession">
              <el-button text :disabled="sending">
                <el-icon><Clock /></el-icon>历史会话（{{ sessions.length }}）
              </el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item v-for="s in sortedSessions" :key="s.id" :command="s.id"
                                    :class="{ 'is-current': s.id === currentId }">
                    <div class="session-item">
                      <span class="session-title">{{ s.title }}</span>
                      <span class="session-time">{{ fmtTime(s.updatedAt) }}</span>
                      <el-icon class="session-del" title="删除该会话"
                               @click.stop="deleteSession(s.id)"><Delete /></el-icon>
                    </div>
                  </el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
            <el-button type="primary" plain :disabled="sending" @click="newSession">
              <el-icon><Plus /></el-icon>新增会话
            </el-button>
          </div>
        </div>
      </template>

      <div ref="listRef" class="msg-list">
        <div v-for="(m, i) in messages" :key="i" :class="['msg', m.role]">
          <div class="bubble">
            <el-alert v-if="m.degraded" type="warning" :closable="false" class="degrade-tip"
                      :title="m.degraded" />
            <div class="text">{{ m.content }}</div>
            <div class="meta" v-if="m.meta">{{ m.meta }}</div>
          </div>
        </div>
        <div v-if="sending" class="msg assistant">
          <div class="bubble typing">正在思考…</div>
        </div>
      </div>

      <div class="suggest">
        <el-tag v-for="q in suggestions" :key="q" class="sug" @click="send(q)">{{ q }}</el-tag>
      </div>

      <div class="input-bar">
        <el-input v-model="question" placeholder="输入安全相关问题，如：高危漏洞如何优先处置？"
                  @keyup.enter="send(question)" />
        <el-button type="primary" :loading="sending" @click="send(question)">发送</el-button>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, nextTick } from 'vue'
import { ElMessage } from 'element-plus'
import { chat, listAiModels } from '../../api/ai'
import { toggleAiModel } from '../../api/system'
import { useUserStore } from '../../stores/user'
import {
  newAiSession, loadSessionStore, saveSessionStore,
  readableAiText as readable, aiToText as toText
} from '../../utils/aiChat'

const userStore = useUserStore()
const username = userStore.user?.username || 'guest'

const sessions = ref([])
const currentId = ref('')
const messages = ref([])
const question = ref('')
const sending = ref(false)
const listRef = ref()

const currentSession = computed(() => sessions.value.find(s => s.id === currentId.value))
const sortedSessions = computed(() => [...sessions.value].sort((a, b) => b.updatedAt - a.updatedAt))

const models = ref([])
const currentModelId = ref(null)

const currentModel = computed(() => models.value.find(m => m.id === currentModelId.value))
const currentModelTag = computed(() =>
  !currentModel.value || currentModel.value.model_type === 'rule_engine' ? 'success' : 'primary')
const currentModelTypeLabel = computed(() => {
  if (!currentModel.value || currentModel.value.model_type === 'rule_engine') return '离线可用'
  return '外部大模型'
})

const suggestions = ['高危漏洞如何优先处置？', '等保三级需要关注哪些方面？', 'SSH 安全加固建议', '如何做好漏洞闭环管理？']

function makeSession() {
  return newAiSession()
}

function persist() {
  saveSessionStore(username, sessions.value, currentId.value)
}

function loadSessions() {
  const data = loadSessionStore(username)
  if (data.sessions.length) {
    data.sessions.forEach(s => {
      (s.messages || []).forEach(m => {
        if (m.role === 'assistant' && typeof m.content === 'string') m.content = readable(m.content)
      })
    })
    sessions.value = data.sessions
    currentId.value = data.sessions.some(s => s.id === data.currentId)
      ? data.currentId
      : sortedSessions.value[0].id
  } else {
    const s = makeSession()
    sessions.value = [s]
    currentId.value = s.id
  }
  messages.value = currentSession.value.messages
  persist()
}

function newSession() {
  const s = makeSession()
  sessions.value.push(s)
  currentId.value = s.id
  messages.value = s.messages
  persist()
  scrollBottom()
}

function switchSession(id) {
  const s = sessions.value.find(x => x.id === id)
  if (!s) return
  currentId.value = id
  messages.value = s.messages
  persist()
  scrollBottom()
}

function deleteSession(id) {
  const idx = sessions.value.findIndex(s => s.id === id)
  if (idx < 0) return
  sessions.value.splice(idx, 1)
  if (!sessions.value.length) {
    const s = makeSession()
    sessions.value = [s]
    currentId.value = s.id
    messages.value = s.messages
  } else if (currentId.value === id) {
    const next = sortedSessions.value[0]
    currentId.value = next.id
    messages.value = next.messages
  }
  persist()
  ElMessage.success('会话已删除')
}

function fmtTime(ts) {
  const d = new Date(ts)
  const p = n => String(n).padStart(2, '0')
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

async function loadModels() {
  models.value = await listAiModels()
  const enabled = models.value.filter(m => m.enabled)
  const preferred = enabled.find(m => m.is_default) || enabled.find(m => m.model_type !== 'rule_engine') || enabled[0]
  if (preferred) currentModelId.value = preferred.id
}

function onModelChange() {
  const m = currentModel.value
  if (m) ElMessage.info(`已切换为「${m.name}」`)
}

async function toggleModel(m, enabled) {
  try {
    await toggleAiModel(m.id, enabled)
    ElMessage.success(enabled ? `模型「${m.name}」已启用` : `模型「${m.name}」已停用`)
  } catch (e) { /* 规则引擎不允许停用，后端拦截 */ }
  await loadModels()
}

async function scrollBottom() {
  await nextTick()
  if (listRef.value) listRef.value.scrollTop = listRef.value.scrollHeight
}

async function send(text) {
  const q = (text || '').trim()
  if (!q || sending.value) return
  const session = currentSession.value
  if (!session) return
  session.messages.push({ role: 'user', content: q })
  if (session.title === '新会话') session.title = q.length > 18 ? `${q.slice(0, 18)}…` : q
  session.updatedAt = Date.now()
  question.value = ''
  sending.value = true
  persist()
  scrollBottom()
  try {
    const res = await chat(q, currentModelId.value)
    const answer = toText(
      res.output?.answer ?? res.output?.content ?? res.output
    ) || '暂未获取到回答'
    session.messages.push({
      role: 'assistant',
      content: answer,
      degraded: res.failed_over ? res.failure_reason : null,
      meta: `${res.model_name || '规则引擎'}${res.model_type === 'rule_engine' ? '（离线）' : ''}`
    })
    session.updatedAt = Date.now()
    persist()
  } catch (e) {
    const reason = e?.response?.data?.detail || e?.message || '请求失败'
    session.messages.push({
      role: 'assistant',
      content: `请求失败：${reason}。请稍后重试。`,
      meta: '系统提示'
    })
    session.updatedAt = Date.now()
    persist()
  } finally {
    sending.value = false
    if (currentId.value === session.id) scrollBottom()
  }
}

onMounted(() => {
  loadSessions()
  loadModels()
  scrollBottom()
})
</script>

<style scoped>
.ai-page { height: calc(100vh - 92px); }
.chat-card { height: 100%; display: flex; flex-direction: column; }
.chat-card :deep(.el-card__body) { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
.chat-header { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; font-weight: 600; }
.header-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-weight: 400; }
.model-bar { display: flex; align-items: center; gap: 8px; font-weight: 400; }
.session-item { display: flex; align-items: center; justify-content: space-between; gap: 20px; min-width: 230px; }
.session-title { max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.session-time { font-size: 12px; color: #9ca3af; }
.session-del { color: #c0c4cc; cursor: pointer; }
.session-del:hover { color: #f56c6c; }
.is-current .session-title { color: #409eff; font-weight: 600; }
.model-label { font-size: 12px; color: #909399; }
.model-option { display: flex; align-items: center; gap: 8px; width: 100%; }
.msg-list { flex: 1; overflow-y: auto; padding: 8px 4px; }
.msg { display: flex; margin-bottom: 14px; }
.msg.user { justify-content: flex-end; }
.bubble {
  max-width: 72%;
  padding: 10px 14px;
  border-radius: 10px;
  background: #f3f4f6;
  color: #1f2937;
  line-height: 1.7;
  white-space: pre-wrap;
}
.msg.user .bubble { background: #409eff; color: #fff; }
.meta { font-size: 11px; color: #9ca3af; margin-top: 6px; }
.msg.user .meta { color: rgba(255, 255, 255, 0.8); }
.typing { color: #9ca3af; }
.degrade-tip { margin-bottom: 8px; }
.degrade-tip :deep(.el-alert__title) { font-size: 12px; font-weight: 400; }
.suggest { display: flex; gap: 8px; flex-wrap: wrap; margin: 8px 0; }
.sug { cursor: pointer; }
.input-bar { display: flex; gap: 10px; padding-top: 10px; border-top: 1px solid #f0f0f0; }
</style>
