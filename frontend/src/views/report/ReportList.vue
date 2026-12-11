<template>
  <div>
    <el-card shadow="never">
      <div class="toolbar">
        <el-select v-model="query.report_type" placeholder="报告类型" clearable style="width: 170px" @change="load">
          <el-option label="漏洞扫描报告" value="vuln_scan" />
          <el-option label="高危漏洞报告" value="high_risk" />
          <el-option label="系统基线检查报告" value="baseline" />
          <el-option label="等保测评报告" value="compliance_check" />
          <el-option label="等保差距分析报告" value="compliance_gap" />
        </el-select>
        <div class="spacer"></div>
        <el-button type="primary" :icon="Plus" @click="openCreate">生成报告</el-button>
      </div>

      <el-table :data="items" v-loading="loading" stripe>
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="name" label="报告名称" min-width="220" show-overflow-tooltip />
        <el-table-column label="类型" width="160">
          <template #default="{ row }">
            {{ REPORT_TYPE_LABEL[row.report_type] || row.report_type }}
          </template>
        </el-table-column>
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="190" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" :disabled="row.status !== 'done'" @click="download(row)">下载</el-button>
            <el-button link type="primary" @click="preview(row)">预览</el-button>
            <el-button link type="danger" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <el-pagination
        class="pager"
        layout="total, prev, pager, next"
        :total="total"
        :page-size="query.page_size"
        :current-page="query.page"
        @current-change="p => { query.page = p; load() }"
      />
    </el-card>

    <el-dialog v-model="createVisible" title="生成安全报告" width="540px">
      <el-form :model="form" label-width="100px">
        <el-form-item label="报告类型">
          <el-radio-group v-model="form.report_type">
            <el-radio-button value="vuln_scan">漏洞扫描</el-radio-button>
            <el-radio-button value="high_risk">高危漏洞</el-radio-button>
            <el-radio-button value="baseline">系统基线</el-radio-button>
            <el-radio-button value="compliance_check">等保测评</el-radio-button>
            <el-radio-button value="compliance_gap">差距分析</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="报告名称">
          <el-input v-model="form.name" placeholder="留空自动生成" />
        </el-form-item>
        <el-form-item v-if="isScanReport(form.report_type)" label="扫描任务">
          <el-select v-model="form.scan_task_id" style="width: 100%">
            <el-option v-for="t in scans" :key="t.id" :label="`${t.name}（${TASK_STATUS_MAP[t.status]?.label || t.status}）`" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item v-else label="测评项目">
          <el-select v-model="form.compliance_project_id" style="width: 100%">
            <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" @click="create">生成</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="previewVisible" title="报告预览" width="900px" top="5vh">
      <iframe v-if="previewUrl" :src="previewUrl" class="preview"></iframe>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { listReports, createReport, downloadReport, getReport, deleteReport } from '../../api/report'
import { listScans } from '../../api/scan'
import { listProjects } from '../../api/compliance'
import { TASK_STATUS_MAP } from '../../utils/format'

const items = ref([])
const total = ref(0)
const loading = ref(false)
const query = reactive({ page: 1, page_size: 20, report_type: '' })
const createVisible = ref(false)
const scans = ref([])
const projects = ref([])
const form = reactive({ report_type: 'vuln_scan', name: '', scan_task_id: null, compliance_project_id: null })
const previewVisible = ref(false)
const previewUrl = ref('')
let timer = null

const REPORT_TYPE_LABEL = {
  vuln_scan: '漏洞扫描报告',
  high_risk: '高危漏洞报告',
  baseline: '系统基线检查报告',
  compliance_check: '等保测评报告',
  compliance_gap: '等保差距分析报告'
}

function isScanReport(t) {
  return ['vuln_scan', 'high_risk', 'baseline'].includes(t)
}

function statusLabel(s) {
  return { pending: '排队中', done: '已生成', failed: '生成失败' }[s] || s
}
function statusType(s) {
  return { pending: 'warning', done: 'success', failed: 'danger' }[s] || 'info'
}

async function load() {
  loading.value = true
  try {
    const data = await listReports(query)
    items.value = data.items
    total.value = data.total
  } finally {
    loading.value = false
  }
}

async function openCreate() {
  createVisible.value = true
  if (!scans.value.length) {
    scans.value = (await listScans({ page: 1, page_size: 100 })).items
    projects.value = (await listProjects({ page: 1, page_size: 100 })).items
  }
}

async function create() {
  if (isScanReport(form.report_type) && !form.scan_task_id) return ElMessage.warning('请选择扫描任务')
  if (!isScanReport(form.report_type) && !form.compliance_project_id) return ElMessage.warning('请选择测评项目')
  await createReport(form)
  ElMessage.success('报告生成任务已提交')
  createVisible.value = false
  load()
}

async function download(row) {
  const blob = await downloadReport(row.id)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${row.name}.html`
  a.click()
  URL.revokeObjectURL(url)
}

async function preview(row) {
  const data = await getReport(row.id)
  if (!data.content_html) return ElMessage.warning('报告尚未生成完成')
  const blob = new Blob([data.content_html], { type: 'text/html' })
  previewUrl.value = URL.createObjectURL(blob)
  previewVisible.value = true
}

async function remove(row) {
  await ElMessageBox.confirm(`确定删除报告「${row.name}」吗？`, '提示', { type: 'warning' })
  await deleteReport(row.id)
  ElMessage.success('已删除')
  load()
}

onMounted(() => {
  load()
  timer = setInterval(() => {
    if (items.value.some(i => i.status === 'pending')) load()
  }, 4000)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 14px; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.preview { width: 100%; height: 70vh; border: none; }
</style>
