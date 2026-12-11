<template>
  <div class="ai-scan-page">
    <el-card shadow="never">
      <template #header>
        <span class="card-title">AI 智能扫描</span>
        <span class="card-desc">输入目标 IP/域名，自动完成「资产登记 → 漏洞扫描 → AI 分析 → 生成 HTML 报告下载」全流程</span>
      </template>

      <el-form :model="form" label-width="90px" class="scan-form">
        <el-form-item label="目标地址" required>
          <el-input v-model="form.target" placeholder="如 10.211.55.15 或 example.com" style="width: 420px" />
        </el-form-item>
        <el-form-item label="资产名称">
          <el-input v-model="form.asset_name" placeholder="留空则自动用目标地址命名" style="width: 420px" />
        </el-form-item>
        <el-form-item label="扫描引擎">
          <el-select v-model="form.engine" style="width: 260px">
            <el-option label="内置端口扫描（推荐）" value="builtin_port" />
            <el-option label="内置 Web 扫描" value="builtin_web" />
          </el-select>
        </el-form-item>
        <el-form-item label="端口范围">
          <el-input v-model="form.port_range" placeholder="留空为常用端口，如 22,80,443 或 1-1024" style="width: 420px" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :icon="Aim" :loading="scanning" @click="startScan" size="large">开始智能扫描</el-button>
          <el-button v-if="reportId" type="success" :icon="Download" @click="download" size="large">下载 HTML 报告</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <el-card v-if="taskId" shadow="never" class="mt">
      <template #header>
        <span>扫描进度：{{ task.name }}</span>
        <el-tag size="small" :type="statusType(task.status)" class="ml">{{ statusLabel(task.status) }}</el-tag>
      </template>
      <el-progress :percentage="task.progress || 0" :stroke-width="12" />
      <div v-if="task.error_msg" class="err">{{ task.error_msg }}</div>

      <div v-if="vulns.length" class="mt">
        <h4>AI 分析结果（{{ vulns.length }} 项漏洞）</h4>
        <el-table :data="vulns" size="small" stripe>
          <el-table-column prop="title" label="漏洞" min-width="220" show-overflow-tooltip />
          <el-table-column prop="cve_id" label="CVE" width="150" />
          <el-table-column label="等级" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="sevType(row.severity)">{{ sevLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="修复建议" min-width="260">
            <template #default="{ row }">{{ row.solution || '-' }}</template>
          </el-table-column>
        </el-table>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref, reactive, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Aim, Download } from '@element-plus/icons-vue'
import { listAssets, createAsset } from '../../api/asset'
import { createScan, startScan as startScanTask, getScan } from '../../api/scan'
import { listVulns, analyzeVuln } from '../../api/vulnerability'
import { createReport, getReport, downloadReport } from '../../api/report'
import { TASK_STATUS_MAP, SEVERITY_MAP } from '../../utils/format'

const form = reactive({ target: '', asset_name: '', engine: 'builtin_port', port_range: '' })
const scanning = ref(false)
const task = ref({})
const taskId = ref(null)
const reportId = ref(null)
const vulns = ref([])
let pollTimer = null

async function startScan() {
  const target = form.target.trim()
  if (!target) return ElMessage.warning('请输入目标地址')
  scanning.value = true
  taskId.value = null
  reportId.value = null
  vulns.value = []
  try {
    // 1. 查找或创建资产
    const ip = target.includes('://') ? target.split('://')[1].split('/')[0] : target
    const { items } = await listAssets({ page: 1, page_size: 200, keyword: ip })
    let asset = items.find(a => a.ip_address === ip || a.domain === ip || a.url === target)
    if (!asset) {
      const a = await createAsset({
        asset_type: 'host',
        name: form.asset_name || ip,
        ip_address: ip.includes('.') && !ip.includes(':') && isNaN(Number(ip)) ? ip : null,
        domain: ip.includes('.') && isNaN(Number(ip.split('.').map(Number).join(''))) ? ip : null,
        url: target.startsWith('http') ? target : null,
        authorized: true,
      })
      asset = a
    }

    // 2. 创建并启动扫描任务
    const scan = await createScan({
      name: `AI 扫描 ${target} ${new Date().toLocaleString('zh-CN', { hour12: false })}`,
      scan_type: form.engine === 'builtin_web' ? 'web' : 'network',
      engine: form.engine,
      asset_ids: [asset.id],
      targets: [target],
      port_range: form.port_range || undefined,
    })
    taskId.value = scan.id
    await startScanTask(scan.id)
    ElMessage.success('扫描任务已启动')
    pollTimer = setInterval(poll, 3000)
  } catch (e) {
    ElMessage.error(`启动失败：${e.message || e}`)
  } finally {
    scanning.value = false
  }
}

async function poll() {
  const t = await getScan(taskId.value)
  task.value = t
  if (['success', 'failed', 'stopped'].includes(t.status)) {
    clearInterval(pollTimer)
    pollTimer = null
    if (t.status === 'success') await afterScan()
  }
}

async function afterScan() {
  ElMessage.success('扫描完成，开始 AI 分析…')
  // 3. 获取该资产漏洞（任务 targets JSON 内含 asset_ids）
  const taskTargets = task.value.targets || {}
  const assetId = Array.isArray(taskTargets.asset_ids) ? taskTargets.asset_ids[0]
    : Array.isArray(taskTargets) ? null : null
  const { items } = assetId
    ? await listVulns({ page: 1, page_size: 100, asset_id: assetId })
    : { items: [] }
  vulns.value = items
  // 4. AI 分析（并行，失败不阻塞）
  await Promise.allSettled(items.map(v => analyzeVuln(v.id)))
  if (items.length) ElMessage.success(`AI 分析完成，共 ${items.length} 项漏洞`)
  // 5. 生成 HTML 报告
  const rep = await createReport({ report_type: 'vuln_scan', scan_task_id: taskId.value })
  reportId.value = rep.id
  // 等待报告生成完成
  const wait = setInterval(async () => {
    const r = await getReport(rep.id)
    if (r.status === 'done') { clearInterval(wait); ElMessage.success('报告已生成，可点击下载') }
  }, 2000)
}

async function download() {
  const blob = await downloadReport(reportId.value)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `漏洞扫描报告_${task.value.name || reportId.value}.html`
  a.click()
  URL.revokeObjectURL(url)
}

const statusType = s => TASK_STATUS_MAP[s]?.type || 'info'
const statusLabel = s => TASK_STATUS_MAP[s]?.label || s || '-'
const sevType = s => SEVERITY_MAP[s]?.type || 'info'
const sevLabel = s => SEVERITY_MAP[s]?.label || s || '-'

onBeforeUnmount(() => clearInterval(pollTimer))
</script>

<style scoped>
.card-title { font-weight: 600; font-size: 15px; }
.card-desc { margin-left: 12px; color: #6b7280; font-size: 13px; }
.scan-form { max-width: 640px; }
.mt { margin-top: 16px; }
.ml { margin-left: 8px; }
.err { color: #f5222d; margin-top: 8px; }
h4 { margin: 12px 0 8px; }
</style>
