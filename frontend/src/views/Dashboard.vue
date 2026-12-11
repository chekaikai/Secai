<template>
  <div class="dashboard-content">
    <div class="section-heading">
      <div>
        <h1>安全态势总览</h1>
        <p>SECURITY SITUATION AWARENESS</p>
      </div>
      <div class="system-status">
        <span class="status-dot"></span>
        系统运行正常
        <span class="current-time">{{ currentTime }}</span>
      </div>
    </div>

    <!-- 指标卡片 -->
    <section class="metrics-grid">
      <div class="metric-card blue">
        <div class="metric-icon"><el-icon><Monitor /></el-icon></div>
        <div class="metric-info">
          <span class="metric-title">管理资产</span>
          <div class="metric-number">
            {{ metrics.asset_total }}
            <small class="green">在线 {{ metrics.asset_online }}</small>
          </div>
          <span class="metric-desc">纳入安全监测的资产总数</span>
        </div>
        <div class="metric-wave"></div>
      </div>

      <div class="metric-card purple">
        <div class="metric-icon"><el-icon><Warning /></el-icon></div>
        <div class="metric-info">
          <span class="metric-title">发现漏洞</span>
          <div class="metric-number">
            {{ metrics.vuln_total }}
            <small class="red">待处理 {{ metrics.vuln_open }}</small>
          </div>
          <span class="metric-desc">累计发现的安全漏洞</span>
        </div>
        <div class="metric-wave"></div>
      </div>

      <div class="metric-card red">
        <div class="metric-icon"><el-icon><CircleCloseFilled /></el-icon></div>
        <div class="metric-info">
          <span class="metric-title">高危风险</span>
          <div class="metric-number">
            {{ metrics.high_critical }}
            <small class="red">整改率 {{ metrics.remediation_rate }}%</small>
          </div>
          <span class="metric-desc">高危及以上等级漏洞</span>
        </div>
        <div class="metric-wave"></div>
      </div>

      <div class="metric-card green">
        <div class="metric-icon"><el-icon><Lock /></el-icon></div>
        <div class="metric-info">
          <span class="metric-title">等保符合率</span>
          <div class="metric-number">
            {{ metrics.compliance_rate }}%
            <small class="green">检查项 {{ metrics.compliance_total }}</small>
          </div>
          <span class="metric-desc">等保测评检查项符合情况</span>
        </div>
        <div class="metric-wave"></div>
      </div>
    </section>

    <!-- 中间区域 -->
    <section class="middle-grid">
      <div class="left-charts">
        <div class="panel trend-panel">
          <div class="panel-header">
            <h3><i></i>漏洞风险趋势</h3>
            <div class="range-switch">
              <span
                v-for="range in ranges"
                :key="range"
                :class="{ selected: activeRange === range }"
                @click="changeRange(range)"
              >{{ range }}</span>
            </div>
          </div>
          <div ref="trendChart" class="chart trend-chart"></div>
        </div>

        <div class="panel asset-panel">
          <div class="panel-header"><h3><i></i>资产类型分布</h3></div>
          <div ref="assetChart" class="chart asset-chart"></div>
        </div>
      </div>

      <!-- 中央全息效果 -->
      <div class="hologram-area">
        <div class="holo-grid"></div>
        <div class="orbit orbit-one"></div>
        <div class="orbit orbit-two"></div>
        <div class="orbit orbit-three"></div>

        <div class="floating-node node-top-left">
          <el-icon><Search /></el-icon><span>漏洞扫描</span>
        </div>
        <div class="floating-node node-top-right">
          <el-icon><Lock /></el-icon><span>等保测评</span>
        </div>
        <div class="floating-node node-bottom-left">
          <el-icon><Files /></el-icon><span>资产管理</span>
        </div>
        <div class="floating-node node-bottom-right">
          <el-icon><Cpu /></el-icon><span>AI 分析</span>
        </div>

        <div class="holo-globe">
          <div class="globe-ring"></div>
          <div class="globe-content">
            <div class="shield-core">
              <el-icon><Lock /></el-icon>
              <strong>SecAI</strong>
            </div>
          </div>
        </div>

        <div class="holo-platform">
          <div class="platform-ring"></div>
          <div class="platform-light"></div>
        </div>

        <div class="holo-caption">
          <span class="caption-dot"></span>
          SECURITY DEFENSE SYSTEM
        </div>
      </div>

      <div class="right-charts">
        <div class="panel vulnerability-panel">
          <div class="panel-header"><h3><i></i>漏洞等级分布</h3></div>
          <div class="vulnerability-content">
            <div ref="vulnerabilityChart" class="chart pie-chart"></div>
            <div class="legend-list">
              <div v-for="item in vulnLevels" :key="item.name">
                <span class="legend-color" :style="{ background: item.color }"></span>
                <span class="legend-name">{{ item.name }}</span>
                <strong>{{ item.count }}</strong>
                <small>{{ item.percent }}</small>
              </div>
            </div>
          </div>
        </div>

        <div class="panel compliance-panel">
          <div class="panel-header"><h3><i></i>等保测评进度</h3></div>
          <div class="compliance-content">
            <div class="compliance-circle">
              <div ref="complianceChart" class="chart compliance-chart"></div>
              <div class="compliance-center">
                <strong>{{ metrics.compliance_rate }}%</strong>
                <span>符合率</span>
              </div>
            </div>

            <div class="compliance-list">
              <div v-for="item in complianceItems" :key="item.name">
                <div class="compliance-label">
                  <el-icon><component :is="item.icon" /></el-icon>
                  <span>{{ item.name }}</span>
                  <strong>{{ item.value }}</strong>
                </div>
                <el-progress
                  :percentage="item.percent"
                  :show-text="false"
                  :stroke-width="7"
                  :color="item.color"
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- 底部区域 -->
    <section class="bottom-grid">
      <div class="panel task-panel">
        <div class="panel-header">
          <h3><i></i>最近扫描任务</h3>
          <a @click="router.push('/scans')">查看全部 →</a>
        </div>

        <el-table :data="recentTasks" class="cyber-table" height="190">
          <el-table-column prop="name" label="任务名称" min-width="140" show-overflow-tooltip />
          <el-table-column label="类型" width="95">
            <template #default="{ row }">{{ row.scan_type || '-' }}</template>
          </el-table-column>
          <el-table-column label="进度" width="120">
            <template #default="{ row }">
              <div class="table-progress">
                <el-progress :percentage="row.progress || 0" :show-text="false" :stroke-width="6" />
                <span>{{ row.progress || 0 }}%</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="90">
            <template #default="{ row }">
              <span class="task-status" :class="statusClass(row.status)">{{ statusLabel(row.status) }}</span>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="panel risk-panel">
        <div class="panel-header">
          <h3><i></i>待整改高危风险 <strong class="risk-count">{{ riskList.length }}</strong></h3>
          <a @click="router.push('/vulnerabilities')">查看全部 →</a>
        </div>

        <el-table :data="riskList" class="cyber-table" height="190">
          <el-table-column prop="title" label="漏洞名称" min-width="150" show-overflow-tooltip />
          <el-table-column label="风险等级" width="85">
            <template #default="{ row }">
              <span class="risk-tag" :class="severityClass(row.severity)">{{ severityLabel(row.severity) }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="asset_ip" label="影响资产" min-width="110" />
          <el-table-column label="发现时间" width="105">
            <template #default="{ row }">{{ (row.first_seen || '').slice(0, 10) }}</template>
          </el-table-column>
        </el-table>
      </div>

      <div class="panel ai-panel">
        <div class="panel-header">
          <h3>
            <span class="ai-avatar">AI</span>
            AI 安全助手
            <small>SecAI Copilot</small>
          </h3>
        </div>

        <div class="ai-content">
          <template v-if="!chatStarted">
            <div class="ai-badge">AI 分析建议</div>
            <p v-if="aiSummary">{{ aiSummary }}</p>
            <ul v-if="aiSuggestions.length">
              <li v-for="(s, i) in aiSuggestions" :key="i">{{ s }}</li>
            </ul>
          </template>

          <template v-else>
            <div ref="chatList" class="ai-chat-list">
              <div v-for="(m, i) in messages" :key="i" :class="['ai-msg', m.role]">
                <div class="ai-bubble">{{ m.content }}</div>
              </div>
              <div v-if="sending" class="ai-msg assistant"><div class="ai-bubble typing">正在思考…</div></div>
            </div>
          </template>

          <div class="ai-input-bar">
            <el-input
              v-model="question"
              placeholder="向 AI 安全助手提问..."
              size="small"
              @keyup.enter="send(question)"
            />
            <el-button type="primary" size="small" :loading="sending" @click="send(question)">发送</el-button>
          </div>

          <div class="ai-actions">
            <el-button type="primary" size="small" @click="send('请基于当前高危漏洞给出风险处置方案')">
              <el-icon><Lightning /></el-icon>一键生成处置方案
            </el-button>
            <el-button size="small" @click="openAiChat">
              <el-icon><ChatDotRound /></el-icon>进入 AI 对话
            </el-button>
          </div>
        </div>
      </div>
    </section>

    <footer class="footer">
      SecAI 智能漏洞扫描与等保测评平台 · Security Intelligence Platform
      <span>系统版本 v1.0.0</span>
    </footer>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import {
  Monitor, Warning, CircleCloseFilled, Lock, Search, Files, Cpu,
  Lightning, ChatDotRound
} from '@element-plus/icons-vue'
import { dashboardStats } from '../api/dashboard'
import { listVulns } from '../api/vulnerability'
import { chat } from '../api/ai'
import { SEVERITY_MAP, TASK_STATUS_MAP } from '../utils/format'
import {
  newAiSession, loadSessionStore, saveSessionStore, aiToText
} from '../utils/aiChat'
import { useUserStore } from '../stores/user'

const router = useRouter()
const userStore = useUserStore()
const username = userStore.user?.username || 'guest'
const dashboardChatKey = `secai_dashboard_ai_${username}`

const stats = ref({})
const riskList = ref([])
const question = ref('')
const sending = ref(false)
const chatStarted = ref(false)
const messages = ref([])
const chatList = ref()
const currentTime = ref('')
let clockTimer
let charts = []

const ranges = ['近7天', '近30天', '近90天']
const activeRange = ref('近7天')

const trendChart = ref()
const assetChart = ref()
const vulnerabilityChart = ref()
const complianceChart = ref()

const metrics = computed(() => {
  const s = stats.value
  const c = s.compliance || {}
  return {
    asset_total: s.asset_total ?? 0,
    asset_online: s.asset_online ?? 0,
    vuln_total: s.vuln_total ?? 0,
    vuln_open: (s.vuln_status?.open || 0) + (s.vuln_status?.confirmed || 0),
    high_critical: s.high_critical ?? 0,
    remediation_rate: s.remediation_rate ?? 0,
    compliance_rate: c.compliance_rate ?? 0,
    compliance_total: c.total ?? 0
  }
})

const vulnLevels = computed(() => {
  const sev = stats.value.vuln_severity || {}
  const defs = [
    { key: 'critical', name: '严重', color: '#ff526f' },
    { key: 'high', name: '高危', color: '#ff8738' },
    { key: 'medium', name: '中危', color: '#ffc343' },
    { key: 'low', name: '低危', color: '#238cff' }
  ]
  const total = defs.reduce((sum, d) => sum + (sev[d.key] || 0), 0)
  return defs.map(d => {
    const count = sev[d.key] || 0
    return {
      name: d.name,
      color: d.color,
      count,
      percent: total ? `${(count / total * 100).toFixed(1)}%` : '0%'
    }
  })
})

const complianceItems = computed(() => {
  const c = stats.value.compliance || {}
  const total = c.total || 0
  const items = [
    { name: '符合项', key: '符合', color: '#22d6ad', icon: Lock },
    { name: '部分符合', key: '部分符合', color: '#26b9ef', icon: Monitor },
    { name: '不符合', key: '不符合', color: '#ff8738', icon: Warning },
    { name: '未检查', key: '未检查', color: '#8ba9ca', icon: Files }
  ]
  return items.map(i => {
    const value = c[i.key] || 0
    return {
      name: i.name,
      color: i.color,
      icon: i.icon,
      value,
      percent: total ? Math.round(value / total * 100) : 0
    }
  })
})

const recentTasks = computed(() => (stats.value.recent_tasks || []).slice(0, 6))

const aiSummary = computed(() => {
  const m = metrics.value
  if (!m.vuln_total && !m.asset_total) return '暂无扫描数据。建议先在「漏洞扫描」创建扫描任务，发现风险后 AI 将给出处置建议。'
  return `当前管理资产 ${m.asset_total} 个，发现漏洞 ${m.vuln_total} 项，其中高危及以上 ${m.high_critical} 项，等保符合率 ${m.compliance_rate}%。`
})

const aiSuggestions = computed(() => {
  const m = metrics.value
  const s = []
  if (m.high_critical > 0) s.push(`建议优先处置 ${m.high_critical} 项高危及以上漏洞，可结合 AI 分析获取修复方案；`)
  if (m.remediation_rate < 60 && m.vuln_total > 0) s.push(`当前漏洞整改率 ${m.remediation_rate}%，建议推进漏洞闭环管理；`)
  if (m.compliance_total > 0 && m.compliance_rate < 80) s.push(`等保符合率 ${m.compliance_rate}%，建议对不符合项开展整改并上传证据；`)
  if (!s.length) s.push('当前整体安全态势良好，建议保持定期扫描与基线核查。')
  return s
})

/* ---------- 图表 ---------- */
function initChart(el, option) {
  if (!el) return null
  const chart = echarts.init(el)
  chart.setOption(option)
  charts.push(chart)
  return chart
}

let trendChartInst = null

function buildTrendData(range) {
  const all = stats.value.vuln_trend_30d || []
  const n = range === '近7天' ? 7 : range === '近90天' ? 30 : 30
  if (range === '近90天') {
    // 按 3 天聚合为约 10 个点
    const agg = []
    for (let i = 0; i < all.length; i += 3) {
      const part = all.slice(i, i + 3)
      agg.push({
        date: part[0]?.date || '',
        count: part.reduce((sum, p) => sum + p.count, 0)
      })
    }
    return agg
  }
  return all.slice(-n)
}

function renderTrend() {
  if (!trendChart.value) return
  const data = buildTrendData(activeRange.value)
  if (trendChartInst) {
    trendChartInst.setOption({
      xAxis: { data: data.map(i => i.date) },
      series: [{ data: data.map(i => i.count) }]
    })
    return
  }
  trendChartInst = initChart(trendChart.value, {
    grid: { left: 35, right: 15, top: 25, bottom: 25 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#071a35',
      borderColor: '#168dff',
      textStyle: { color: '#d9edff' }
    },
    xAxis: {
      type: 'category',
      data: data.map(i => i.date),
      boundaryGap: false,
      axisLine: { lineStyle: { color: '#23466c' } },
      axisLabel: { color: '#9db9d7', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: 'rgba(71,130,190,.18)', type: 'dashed' } },
      axisLabel: { color: '#9db9d7' }
    },
    series: [{
      name: '漏洞数量',
      type: 'line',
      smooth: true,
      data: data.map(i => i.count),
      symbol: 'circle',
      symbolSize: 7,
      lineStyle: { width: 3, color: '#24aaff' },
      itemStyle: { color: '#35c4ff', borderColor: '#fff', borderWidth: 1 },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(27,155,255,.35)' },
          { offset: 1, color: 'rgba(27,155,255,.01)' }
        ])
      }
    }]
  })
}

function changeRange(range) {
  activeRange.value = range
  renderTrend()
}

/* ---------- AI 面板 ---------- */
async function scrollChat() {
  await nextTick()
  if (chatList.value) chatList.value.scrollTop = chatList.value.scrollHeight
}

// 大屏 AI 面板对话持久化，切换页面/刷新后不丢失
function restorePanel() {
  try {
    const saved = JSON.parse(localStorage.getItem(dashboardChatKey) || 'null')
    if (saved && Array.isArray(saved.messages) && saved.messages.length) {
      messages.value = saved.messages.map(m => m.role === 'assistant'
        ? { ...m, content: aiToText(m.content) }
        : m)
      chatStarted.value = true
    }
  } catch (e) { /* 忽略损坏数据 */ }
}

function persistPanel() {
  try {
    localStorage.setItem(dashboardChatKey, JSON.stringify({
      messages: messages.value,
      chatStarted: chatStarted.value
    }))
  } catch (e) { /* 存储不可用时忽略 */ }
}

// 带着大屏对话进入 AI 助手，并创建新会话
function openAiChat() {
  const data = loadSessionStore(username)
  const msgs = messages.value.length ? messages.value.map(m => ({ ...m })) : null
  const session = newAiSession(msgs)
  const firstUser = (msgs || []).find(m => m.role === 'user')
  if (firstUser) {
    session.title = firstUser.content.length > 18
      ? `${firstUser.content.slice(0, 18)}…`
      : firstUser.content
  } else {
    session.title = '大屏 AI 分析'
  }
  data.sessions.push(session)
  saveSessionStore(username, data.sessions, session.id)
  router.push('/ai')
}

async function send(text) {
  const q = (text || '').trim()
  if (!q || sending.value) return
  chatStarted.value = true
  messages.value.push({ role: 'user', content: q })
  question.value = ''
  sending.value = true
  persistPanel()
  scrollChat()
  try {
    const res = await chat(q)
    const answer = aiToText(
      res.output?.answer ?? res.output?.content ?? res.output
    ) || '暂未获取到回答'
    messages.value.push({
      role: 'assistant',
      content: answer + (res.failed_over && res.failure_reason ? `\n（${res.failure_reason}）` : '')
    })
  } catch (e) {
    messages.value.push({ role: 'assistant', content: 'AI 服务暂不可用，请稍后重试。' })
  } finally {
    sending.value = false
    persistPanel()
    scrollChat()
  }
}

/* ---------- 工具 ---------- */
function statusLabel(s) {
  return TASK_STATUS_MAP[s]?.label || s || '-'
}
function statusClass(s) {
  const map = { success: 'success', running: 'running', queued: 'running', pending: 'pending', failed: 'failed', stopped: 'pending' }
  return map[s] || 'pending'
}
function severityLabel(s) {
  return SEVERITY_MAP[s]?.label || s || '-'
}
function severityClass(s) {
  return s === 'critical' ? 'critical' : 'high'
}

function updateTime() {
  currentTime.value = new Date().toLocaleString('zh-CN', { hour12: false })
}

function resizeCharts() {
  charts.forEach(c => c.resize())
}

/* ---------- 初始化 ---------- */
async function load() {
  stats.value = await dashboardStats().catch(() => ({}))
  const s = stats.value

  renderTrend()

  // 资产类型柱状图
  const assetTypes = Object.entries(s.asset_types || {})
  initChart(assetChart.value, {
    grid: { left: 20, right: 15, top: 25, bottom: 25 },
    tooltip: { trigger: 'item' },
    xAxis: {
      type: 'category',
      data: assetTypes.map(([k]) => k),
      axisLine: { lineStyle: { color: '#31557c' } },
      axisLabel: { color: '#c2d7ee', fontSize: 11 }
    },
    yAxis: { show: false },
    series: [{
      type: 'bar',
      barWidth: 35,
      data: assetTypes.map(([, v], idx) => ({
        value: v,
        itemStyle: { color: ['#168eff', '#795fff', '#238dff', '#21c6ed', '#727aff'][idx % 5] }
      })),
      label: { show: true, position: 'top', color: '#e9f5ff', fontWeight: 'bold' },
      itemStyle: {
        borderRadius: [5, 5, 0, 0],
        shadowBlur: 15,
        shadowColor: 'rgba(0,145,255,.5)'
      }
    }]
  })

  // 漏洞等级环形图
  const sev = s.vuln_severity || {}
  initChart(vulnerabilityChart.value, {
    tooltip: { trigger: 'item' },
    series: [{
      type: 'pie',
      radius: ['55%', '78%'],
      center: ['50%', '50%'],
      label: { show: false },
      data: [
        { value: sev.critical || 0, name: '严重', itemStyle: { color: '#ff526f' } },
        { value: sev.high || 0, name: '高危', itemStyle: { color: '#ff8738' } },
        { value: sev.medium || 0, name: '中危', itemStyle: { color: '#ffc343' } },
        { value: sev.low || 0, name: '低危', itemStyle: { color: '#238cff' } }
      ],
      itemStyle: { borderColor: '#07172d', borderWidth: 3 }
    }]
  })

  // 等保符合率环形
  initChart(complianceChart.value, {
    series: [{
      type: 'pie',
      radius: ['78%', '92%'],
      silent: true,
      label: { show: false },
      data: [
        { value: s.compliance?.compliance_rate || 0, itemStyle: { color: '#22d6ad' } },
        { value: Math.max(0, 100 - (s.compliance?.compliance_rate || 0)), itemStyle: { color: '#17334b' } }
      ]
    }]
  })

  // 待整改高危风险 TOP（后端 severity 为精确匹配，取一页后前端过滤）
  try {
    const res = await listVulns({ page: 1, page_size: 50 })
    riskList.value = (res.items || []).filter(v =>
      ['critical', 'high'].includes(v.severity) &&
      !['fixed', 'closed'].includes(v.status)
    ).slice(0, 5)
  } catch (e) {
    riskList.value = []
  }
}

onMounted(async () => {
  restorePanel()
  updateTime()
  clockTimer = setInterval(updateTime, 1000)
  await nextTick()
  await load()
  window.addEventListener('resize', resizeCharts)
  if (chatStarted.value) scrollChat()
})

onBeforeUnmount(() => {
  if (clockTimer) clearInterval(clockTimer)
  window.removeEventListener('resize', resizeCharts)
  charts.forEach(c => c.dispose())
  charts = []
})
</script>

<style scoped>
* { box-sizing: border-box; }

.dashboard-content {
  color: #e6f3ff;
  max-width: 1900px;
  margin: 0 auto;
}

.section-heading {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
}

.section-heading h1 {
  font-size: 21px;
  margin: 0 0 4px;
  letter-spacing: 2px;
}

.section-heading p {
  font-size: 9px;
  color: #4687c4;
  letter-spacing: 2px;
  margin: 0;
}

.system-status {
  display: flex;
  align-items: center;
  gap: 9px;
  color: #3ce3bc;
  font-size: 12px;
}

.status-dot,
.caption-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #1de5b2;
  box-shadow: 0 0 12px #1de5b2;
  animation: blink 1.8s infinite;
}

.current-time {
  margin-left: 20px;
  color: #7698bb;
}

/* ---------- 指标卡 ---------- */
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
  margin-bottom: 17px;
}

.metric-card {
  position: relative;
  height: 111px;
  padding: 18px 20px;
  display: flex;
  align-items: center;
  gap: 17px;
  overflow: hidden;
  border-radius: 12px;
  background: linear-gradient(120deg, rgba(11, 39, 74, .96), rgba(4, 19, 40, .97));
  border: 1px solid var(--card-color);
  box-shadow: inset 0 0 20px var(--card-shadow), 0 0 13px var(--card-shadow);
}

.metric-card.blue {
  --card-color: rgba(37, 160, 255, .75);
  --card-shadow: rgba(0, 130, 255, .16);
}

.metric-card.purple {
  --card-color: rgba(151, 105, 255, .75);
  --card-shadow: rgba(128, 76, 255, .16);
}

.metric-card.red {
  --card-color: rgba(255, 83, 111, .7);
  --card-shadow: rgba(255, 54, 88, .15);
}

.metric-card.green {
  --card-color: rgba(22, 217, 180, .75);
  --card-shadow: rgba(0, 219, 177, .15);
}

.metric-icon {
  width: 57px;
  height: 57px;
  min-width: 57px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  font-size: 28px;
  color: #43baff;
  background: rgba(25, 135, 255, .15);
  box-shadow: 0 0 25px rgba(27, 151, 255, .2);
}

.purple .metric-icon {
  color: #a98bff;
  background: rgba(133, 94, 255, .15);
}

.red .metric-icon {
  color: #ff758a;
  background: rgba(255, 74, 100, .15);
}

.green .metric-icon {
  color: #24e2bc;
  background: rgba(23, 220, 177, .15);
}

.metric-info {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 5px;
  z-index: 1;
}

.metric-title {
  color: #b7cde5;
  font-size: 13px;
}

.metric-number {
  font-size: 28px;
  font-weight: bold;
  letter-spacing: 1px;
  white-space: nowrap;
}

.metric-number small {
  font-size: 11px;
  margin-left: 7px;
  font-weight: normal;
}

.metric-number .green { color: #21dfb3; }
.metric-number .red { color: #ff687c; }

.metric-desc {
  font-size: 11px;
  color: #87a4c5;
}

.metric-wave {
  position: absolute;
  right: -20px;
  bottom: -30px;
  width: 160px;
  height: 70px;
  border-top: 2px solid var(--card-color);
  border-radius: 50%;
  transform: rotate(-13deg);
  opacity: .7;
}

/* ---------- 中间区域 ---------- */
.middle-grid {
  display: grid;
  grid-template-columns: minmax(280px, 1fr) minmax(320px, 1.18fr) minmax(280px, 1fr);
  gap: 15px;
  min-height: 408px;
}

.left-charts,
.right-charts {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.panel {
  position: relative;
  min-width: 0;
  overflow: hidden;
  border: 1px solid rgba(35, 139, 240, .42);
  border-radius: 12px;
  background: linear-gradient(145deg, rgba(8, 30, 57, .97), rgba(4, 17, 36, .97));
  box-shadow: inset 0 0 20px rgba(0, 100, 210, .07), 0 0 13px rgba(0, 91, 180, .08);
}

.panel::before {
  content: "";
  position: absolute;
  top: 0;
  left: 20%;
  width: 60%;
  height: 1px;
  background: linear-gradient(90deg, transparent, #36baff, transparent);
}

.panel-header {
  height: 45px;
  padding: 0 15px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid rgba(49, 120, 184, .2);
  flex-shrink: 0;
}

.panel-header h3 {
  display: flex;
  align-items: center;
  gap: 9px;
  margin: 0;
  color: #e1f0ff;
  font-size: 14px;
}

.panel-header h3 > i {
  width: 3px;
  height: 15px;
  background: #26baff;
  box-shadow: 0 0 8px #26baff;
  border-radius: 3px;
}

.panel-header a {
  color: #55baff;
  font-size: 11px;
  cursor: pointer;
}

.trend-panel,
.vulnerability-panel { height: 219px; }

.asset-panel,
.compliance-panel { height: 177px; }

.chart { width: 100%; }
.trend-chart { height: 168px; }
.asset-chart { height: 130px; }

.range-switch {
  display: flex;
  align-items: center;
  gap: 5px;
}

.range-switch span {
  padding: 4px 8px;
  border: 1px solid rgba(80, 140, 200, .3);
  border-radius: 5px;
  color: #8ba9ca;
  font-size: 10px;
  cursor: pointer;
}

.range-switch span.selected {
  color: #fff;
  background: rgba(0, 131, 255, .3);
  border-color: #269fff;
  box-shadow: 0 0 9px rgba(0, 145, 255, .3);
}

/* ---------- 全息区域 ---------- */
.hologram-area {
  position: relative;
  min-width: 0;
  min-height: 408px;
  overflow: hidden;
  background:
    radial-gradient(ellipse at center 67%, rgba(0, 143, 255, .27), transparent 48%),
    radial-gradient(ellipse at center 45%, rgba(0, 90, 210, .13), transparent 62%);
}

.holo-grid {
  position: absolute;
  width: 120%;
  height: 45%;
  bottom: 0;
  left: -10%;
  transform: perspective(180px) rotateX(55deg);
  background-image:
    linear-gradient(rgba(0, 150, 255, .18) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0, 150, 255, .18) 1px, transparent 1px);
  background-size: 30px 30px;
  mask-image: linear-gradient(transparent, black);
}

.orbit {
  position: absolute;
  left: 50%;
  top: 54%;
  border: 1px solid rgba(0, 174, 255, .6);
  border-radius: 50%;
  transform: translate(-50%, -50%) rotateX(68deg);
  box-shadow: 0 0 12px rgba(0, 159, 255, .4);
}

.orbit-one { width: 95%; height: 42%; }
.orbit-two { width: 77%; height: 34%; border-color: rgba(0, 209, 255, .7); }
.orbit-three { width: 58%; height: 26%; border-color: rgba(50, 115, 255, .8); }

.holo-globe {
  position: absolute;
  width: 235px;
  height: 235px;
  left: 50%;
  top: 44%;
  transform: translate(-50%, -50%);
  border-radius: 50%;
  display: grid;
  place-items: center;
  background: radial-gradient(circle at 40% 35%, rgba(32, 190, 255, .38), rgba(0, 46, 128, .24) 48%, transparent 70%);
  border: 1px solid rgba(25, 181, 255, .7);
  box-shadow: 0 0 20px rgba(0, 174, 255, .5), inset 0 0 30px rgba(0, 147, 255, .4);
  animation: globePulse 3s ease-in-out infinite;
}

.globe-ring {
  position: absolute;
  inset: 9px;
  border: 1px dashed rgba(70, 190, 255, .65);
  border-radius: 50%;
  animation: rotate 22s linear infinite;
}

.globe-content {
  width: 155px;
  height: 155px;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(0, 137, 255, .24), transparent 70%);
}

.shield-core {
  width: 125px;
  height: 145px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
  gap: 2px;
  clip-path: polygon(50% 0, 95% 18%, 90% 72%, 50% 100%, 10% 72%, 5% 18%);
  background: linear-gradient(145deg, #52d8ff, #1263db 55%, #062c80);
  color: white;
  filter: drop-shadow(0 0 15px #149eff);
  box-shadow: inset 0 0 20px rgba(255, 255, 255, .35);
}

.shield-core .el-icon {
  font-size: 49px;
  filter: drop-shadow(0 0 10px #fff);
}

.shield-core strong {
  font-size: 22px;
  letter-spacing: 1px;
  text-shadow: 0 0 12px #fff;
}

.holo-platform {
  position: absolute;
  width: 76%;
  height: 45px;
  left: 12%;
  bottom: 30px;
  border: 3px solid #20bfff;
  border-radius: 50%;
  transform: perspective(120px) rotateX(45deg);
  box-shadow: 0 0 14px #159fff, 0 0 35px rgba(0, 153, 255, .8), inset 0 0 20px #0a83ff;
}

.platform-ring {
  position: absolute;
  inset: 7px 15%;
  border: 2px solid #72eaff;
  border-radius: 50%;
}

.platform-light {
  position: absolute;
  width: 30%;
  height: 3px;
  top: 50%;
  left: 35%;
  background: #a4f5ff;
  box-shadow: 0 0 15px #1caaff;
}

.floating-node {
  position: absolute;
  z-index: 2;
  width: 100px;
  height: 68px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  border: 1px solid #19baff;
  border-radius: 9px;
  color: #c7edff;
  background: linear-gradient(135deg, rgba(8, 66, 119, .95), rgba(4, 23, 54, .9));
  box-shadow: 0 0 15px rgba(0, 160, 255, .4), inset 0 0 15px rgba(0, 148, 255, .18);
  font-size: 11px;
  animation: float 4s ease-in-out infinite;
}

.floating-node .el-icon {
  color: #48d9ff;
  font-size: 22px;
}

.node-top-left { top: 12%; left: 8%; }
.node-top-right { top: 12%; right: 8%; animation-delay: .5s; }
.node-bottom-left { bottom: 27%; left: 2%; animation-delay: 1s; }
.node-bottom-right { bottom: 27%; right: 2%; animation-delay: 1.5s; }

.holo-caption {
  position: absolute;
  bottom: 7px;
  left: 50%;
  transform: translateX(-50%);
  display: flex;
  align-items: center;
  gap: 8px;
  color: #5aa6db;
  font-size: 9px;
  letter-spacing: 2px;
  white-space: nowrap;
}

/* ---------- 漏洞等级 ---------- */
.vulnerability-content {
  display: flex;
  align-items: center;
  height: 170px;
  padding: 0 8px;
}

.pie-chart {
  width: 48%;
  height: 160px;
}

.legend-list {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 15px;
  padding-right: 7px;
}

.legend-list > div {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 11px;
  white-space: nowrap;
}

.legend-color {
  width: 9px;
  height: 9px;
  border-radius: 2px;
}

.legend-name {
  color: #c3d6eb;
  flex: 1;
}

.legend-list strong { color: #eaf5ff; }
.legend-list small { color: #8ba7c5; }

/* ---------- 等保进度 ---------- */
.compliance-content {
  height: 130px;
  display: flex;
  align-items: center;
  padding: 0 12px;
  gap: 10px;
}

.compliance-circle {
  position: relative;
  width: 115px;
  height: 115px;
  flex-shrink: 0;
}

.compliance-chart {
  width: 100%;
  height: 100%;
}

.compliance-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  pointer-events: none;
}

.compliance-center strong {
  color: #e4f7ff;
  font-size: 20px;
}

.compliance-center span {
  color: #8cb5d5;
  font-size: 10px;
}

.compliance-list {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.compliance-label {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 4px;
  color: #afc8e3;
  font-size: 10px;
}

.compliance-label .el-icon {
  color: #49baff;
  font-size: 13px;
}

.compliance-label span {
  flex: 1;
  white-space: nowrap;
}

.compliance-label strong { color: #d9edff; }

/* ---------- 底部 ---------- */
.bottom-grid {
  display: grid;
  grid-template-columns: 1.15fr 1fr .82fr;
  gap: 15px;
  margin-top: 16px;
}

.task-panel,
.risk-panel,
.ai-panel { height: 243px; }

.risk-count {
  color: #ff697e;
  font-size: 18px;
}

.cyber-table {
  width: 100%;
  background: transparent !important;
  --el-table-border-color: rgba(53, 114, 170, .18);
  --el-table-header-bg-color: rgba(13, 48, 83, .75);
  --el-table-tr-bg-color: transparent;
  --el-table-row-hover-bg-color: rgba(20, 116, 202, .15);
  --el-table-bg-color: transparent;
  --el-table-text-color: #c8dcef;
  --el-table-header-text-color: #8fb7dc;
}

.cyber-table :deep(.el-table__inner-wrapper::before) { display: none; }

.cyber-table :deep(th.el-table__cell) {
  background: rgba(10, 41, 75, .8) !important;
  height: 32px;
  padding: 4px 0;
  font-size: 10px;
  border-bottom-color: rgba(45, 118, 181, .22);
}

.cyber-table :deep(td.el-table__cell) {
  height: 34px;
  padding: 3px 0;
  font-size: 10px;
  border-bottom-color: rgba(45, 118, 181, .17);
}

.cyber-table :deep(.el-table__body tr) { background: transparent; }

.cyber-table :deep(.el-table__body tr:hover > td) {
  background: rgba(20, 116, 202, .15) !important;
}

.cyber-table :deep(.el-scrollbar__bar) { display: none; }

.table-progress {
  display: flex;
  align-items: center;
  gap: 6px;
}

.table-progress .el-progress { width: 65px; }

.table-progress span {
  font-size: 9px;
  color: #a9c9e7;
}

.table-progress :deep(.el-progress-bar__outer) { background: #183958; }

.table-progress :deep(.el-progress-bar__inner) {
  background: linear-gradient(90deg, #168aff, #36d9ff);
}

.task-status {
  padding: 3px 6px;
  border-radius: 10px;
  font-size: 9px;
}

.task-status.success {
  color: #27e0b0;
  background: rgba(22, 213, 169, .13);
}

.task-status.running {
  color: #39baff;
  background: rgba(39, 154, 255, .15);
}

.task-status.pending {
  color: #9aaec5;
  background: rgba(130, 153, 180, .15);
}

.task-status.failed {
  color: #ff7287;
  background: rgba(255, 76, 103, .15);
}

.risk-tag {
  display: inline-block;
  min-width: 40px;
  text-align: center;
  padding: 3px 7px;
  border-radius: 5px;
  font-size: 9px;
}

.risk-tag.critical {
  color: #ff7287;
  background: rgba(255, 76, 103, .2);
}

.risk-tag.high {
  color: #ff9b64;
  background: rgba(255, 125, 55, .18);
}

/* ---------- AI 面板 ---------- */
.ai-panel {
  border-color: rgba(119, 99, 255, .65);
  box-shadow: inset 0 0 25px rgba(102, 75, 255, .08), 0 0 15px rgba(111, 75, 255, .12);
}

.ai-avatar {
  width: 27px;
  height: 27px;
  display: grid;
  place-items: center;
  color: white;
  font-size: 10px;
  font-weight: bold;
  border-radius: 50%;
  background: linear-gradient(135deg, #9b5cff, #3a70ff);
  box-shadow: 0 0 12px rgba(133, 88, 255, .6);
}

.ai-panel .panel-header small {
  color: #8299bc;
  font-size: 10px;
  font-weight: normal;
}

.ai-content {
  padding: 11px 14px;
  display: flex;
  flex-direction: column;
  height: calc(100% - 45px);
}

.ai-badge {
  display: inline-block;
  align-self: flex-start;
  padding: 4px 10px;
  color: #c2a8ff;
  background: rgba(123, 87, 255, .17);
  border: 1px solid rgba(151, 109, 255, .4);
  border-radius: 12px;
  font-size: 10px;
}

.ai-content p {
  margin: 10px 0 6px;
  color: #c6d9ef;
  font-size: 11px;
  line-height: 1.7;
}

.ai-content p strong {
  color: #ff718b;
  font-size: 14px;
}

.ai-content ul {
  padding-left: 15px;
  margin: 5px 0 8px;
  color: #a8c0dc;
  font-size: 10px;
  line-height: 1.8;
}

.ai-content li::marker { color: #a58bff; }

.ai-chat-list {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding-right: 4px;
}

.ai-msg { display: flex; margin-bottom: 8px; }
.ai-msg.user { justify-content: flex-end; }

.ai-bubble {
  max-width: 88%;
  padding: 7px 10px;
  border-radius: 8px;
  background: rgba(11, 35, 66, .85);
  border: 1px solid rgba(70, 110, 170, .4);
  color: #c6d9ef;
  font-size: 11px;
  line-height: 1.6;
  white-space: pre-wrap;
}

.ai-msg.user .ai-bubble {
  background: linear-gradient(90deg, rgba(86, 103, 255, .55), rgba(22, 139, 255, .55));
  border-color: rgba(120, 140, 255, .5);
  color: #fff;
}

.typing { color: #8299bc; }

.ai-input-bar {
  display: flex;
  gap: 7px;
  margin-top: auto;
  padding-top: 8px;
}

.ai-input-bar :deep(.el-input__wrapper) {
  background: rgba(7, 24, 48, .9);
  box-shadow: 0 0 0 1px rgba(70, 110, 170, .45) inset;
  border-radius: 6px;
}

.ai-input-bar :deep(.el-input__inner) { color: #dbeaf9; }

.ai-actions {
  display: flex;
  gap: 7px;
  margin-top: 8px;
}

.ai-actions .el-button {
  flex: 1;
  height: 30px;
  padding: 0 7px;
  font-size: 10px;
  border-radius: 6px;
}

.ai-actions .el-button--primary {
  border: none;
  background: linear-gradient(90deg, #6559ff, #168bff);
  box-shadow: 0 0 12px rgba(86, 103, 255, .3);
}

.ai-actions .el-button:not(.el-button--primary) {
  color: #c2d8ef;
  background: rgba(11, 35, 66, .8);
  border-color: #426b9e;
}

.footer {
  display: flex;
  justify-content: space-between;
  padding: 12px 4px 2px;
  color: #577b9f;
  font-size: 10px;
}

/* ---------- 动画 ---------- */
@keyframes blink {
  50% { opacity: .35; }
}

@keyframes rotate {
  to { transform: rotate(360deg); }
}

@keyframes float {
  50% { margin-top: -7px; }
}

@keyframes globePulse {
  50% {
    box-shadow: 0 0 35px rgba(0, 174, 255, .75), inset 0 0 45px rgba(0, 147, 255, .5);
  }
}

/* ---------- 响应式 ---------- */
@media (max-width: 1250px) {
  .middle-grid {
    grid-template-columns: minmax(250px, 1fr) minmax(250px, 1fr);
  }

  .hologram-area { display: none; }

  .bottom-grid { grid-template-columns: 1fr 1fr; }

  .ai-panel {
    grid-column: 1 / -1;
    height: auto;
  }
}

@media (max-width: 850px) {
  .metrics-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .middle-grid, .bottom-grid { grid-template-columns: 1fr; }
  .ai-panel { grid-column: auto; }
}

@media (max-width: 550px) {
  .metrics-grid { grid-template-columns: 1fr; }
  .system-status { font-size: 10px; }
  .current-time { display: none; }
}
</style>
