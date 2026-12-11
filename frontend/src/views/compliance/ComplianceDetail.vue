<template>
  <div v-loading="loading">
    <el-page-header @back="$router.push('/compliance')" class="mb">
      <template #content>
        <span class="title">{{ project.name }}</span>
        <el-tag size="small" class="ml">{{ project.standard }} {{ project.level }}</el-tag>
      </template>
      <template #extra>
        <el-button @click="openGap">差距分析</el-button>
        <el-button type="primary" :icon="MagicStick" :loading="analyzing" @click="doAnalyze">AI 差距分析</el-button>
      </template>
    </el-page-header>

    <el-row :gutter="12" class="mb">
      <el-col :span="6"><el-card shadow="never" class="mini"><div class="num">{{ project.overall_score }}</div><div class="label">整体得分</div></el-card></el-col>
      <el-col :span="6">
        <el-card shadow="never" class="mini clickable" :class="{ active: filter.status === '未检查' }"
                 @click="quickFilter('未检查')">
          <div class="num">{{ project.progress }}%</div><div class="label">测评进度（点此看未检查）</div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="never" class="mini clickable" :class="{ active: filter.status === '' }"
                 @click="quickFilter('all')">
          <div class="num">{{ controls.length }}</div><div class="label">检查项总数（点此看全部）</div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="never" class="mini clickable danger-card" :class="{ active: filter.status === '整改' }"
                 @click="quickFilter('整改')">
          <div class="num danger">{{ noncompliantCount }}</div><div class="label">待整改项（点此查看）</div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never">
      <div class="toolbar">
        <el-select v-model="filter.category" placeholder="安全分类" clearable style="width: 180px" @change="loadControls">
          <el-option v-for="c in categories" :key="c" :label="c" :value="c" />
        </el-select>
        <el-select v-model="filter.status" placeholder="检查状态" clearable style="width: 220px">
          <el-option label="待整改（不符合/部分符合）" value="整改" />
          <el-option v-for="(v, k) in CONTROL_STATUS_MAP" :key="k" :label="v.label" :value="k" />
        </el-select>
        <span class="filter-hint">共 {{ visibleControls.length }} 条，展开行可查看逐项符合/不符合说明</span>
      </div>

      <el-table ref="tableRef" :data="visibleControls" size="small" stripe>
        <el-table-column type="expand" width="34">
          <template #default="{ row }">
            <div class="detail-wrap">
              <div class="detail-head">
                <span class="detail-title">{{ row.control_code }} {{ row.control_name }}</span>
                <template v-if="row._detail && row._detail.counts">
                  <el-tag type="success" effect="plain" size="small">符合 {{ row._detail.counts['符合'] }}</el-tag>
                  <el-tag type="danger" effect="plain" size="small">不符合 {{ row._detail.counts['不符合'] }}</el-tag>
                  <el-tooltip content="未读取到相关配置项或命令无输出，无法自动判断是否符合，需要人工登录主机核查；整改建议见下方明细" placement="top">
                    <el-tag type="info" effect="plain" size="small">无法判定 {{ row._detail.counts['无法判定'] }}</el-tag>
                  </el-tooltip>
                  <span class="checked-at">检查时间：{{ row._detail.checked_at }}</span>
                </template>
              </div>
              <div v-if="row._detail && row._detail.counts && row._detail.counts['无法判定'] > 0" class="detail-tip">
                「无法判定」表示自动检查未读取到相关配置项或命令无输出，不能据此认定符合或不符合，需人工登录主机核查；各子项已给出对应整改建议。
              </div>
              <div class="detail-row"><span class="k">检查方法</span><span>{{ row.check_method || '-' }}</span></div>
              <div class="detail-row"><span class="k">结果说明</span><span>{{ row.result_detail || '暂无检查结果' }}</span></div>

              <template v-if="row._detail && row._detail.assets && row._detail.assets.length">
                <div v-for="(asset, ai) in row._detail.assets" :key="ai" class="asset-block">
                  <div class="asset-title">
                    资产：{{ asset.asset_name }}（{{ asset.host }}）
                    <el-tag size="small" :type="statusType(asset.status)">{{ asset.status }}</el-tag>
                  </div>
                  <el-alert v-if="asset.error" :title="asset.error" type="warning" :closable="false" show-icon />
                  <el-table v-if="asset.sub_checks && asset.sub_checks.length" :data="asset.sub_checks" size="small" border>
                    <el-table-column prop="name" label="子要求" min-width="230" show-overflow-tooltip />
                    <el-table-column label="判定" width="96">
                      <template #default="{ row: sub }">
                        <el-tag size="small" :type="statusType(sub.status)">{{ sub.status }}</el-tag>
                      </template>
                    </el-table-column>
                    <el-table-column prop="detail" label="检测结果" min-width="280" show-overflow-tooltip />
                    <el-table-column label="整改建议" min-width="240" show-overflow-tooltip>
                      <template #default="{ row: sub }">
                        {{ sub.suggestion || (sub.status === '符合' ? '—' : '请人工登录主机核查，并按检查方法补充配置') }}
                      </template>
                    </el-table-column>
                  </el-table>
                </div>
              </template>
              <el-empty v-else description="暂无自动检查明细，执行「自动检查」后可查看逐项检测结果" :image-size="56" />
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="control_code" label="条款" width="90" />
        <el-table-column prop="category" label="分类" width="120" />
        <el-table-column prop="control_name" label="检查项" min-width="200" show-overflow-tooltip />
        <el-table-column prop="requirement" label="要求" min-width="240" show-overflow-tooltip />
        <el-table-column prop="check_type" label="方式" width="80">
          <template #default="{ row }">{{ row.check_type === 'auto' ? '自动' : '人工' }}</template>
        </el-table-column>
        <el-table-column prop="risk_level" label="风险" width="70" />
        <el-table-column label="状态" width="140">
          <template #default="{ row }">
            <el-tag size="small" :type="CONTROL_STATUS_MAP[row.status]?.type || 'info'">{{ row.status }}</el-tag>
            <el-button v-if="row.auto_result" link type="primary" size="small" class="detail-link"
                       @click="tableRef.toggleRowExpansion(row)">明细</el-button>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="260" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openEvaluate(row)">测评</el-button>
            <el-button v-if="row.check_type === 'auto'" link type="success" @click="doAutoCheck(row)">自动检查</el-button>
            <el-upload
              :show-file-list="false"
              :http-request="opt => doUpload(row, opt.file)"
              style="display: inline-block; margin-left: 8px"
            >
              <el-button link type="warning">上传证据</el-button>
            </el-upload>
            <el-button link type="danger" @click="removeControl(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-dialog v-model="evalVisible" title="提交测评结果" width="560px">
      <el-descriptions :column="1" border class="mb">
        <el-descriptions-item label="检查项">{{ current.control_code }} {{ current.control_name }}</el-descriptions-item>
        <el-descriptions-item label="要求">{{ current.requirement }}</el-descriptions-item>
        <el-descriptions-item label="检查方法">{{ current.check_method || '-' }}</el-descriptions-item>
      </el-descriptions>
      <el-form :model="evalForm" label-width="90px">
        <el-form-item label="测评结论">
          <el-radio-group v-model="evalForm.status">
            <el-radio-button value="符合">符合</el-radio-button>
            <el-radio-button value="部分符合">部分符合</el-radio-button>
            <el-radio-button value="不符合">不符合</el-radio-button>
            <el-radio-button value="不适用">不适用</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="风险等级">
          <el-select v-model="evalForm.risk_level" style="width: 100%">
            <el-option label="高" value="高" />
            <el-option label="中" value="中" />
            <el-option label="低" value="低" />
          </el-select>
        </el-form-item>
        <el-form-item label="结果说明">
          <el-input v-model="evalForm.result_detail" type="textarea" :rows="3" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="evalVisible = false">取消</el-button>
        <el-button type="primary" @click="submitEval">提交</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="gapVisible" title="差距分析" width="720px">
      <el-table :data="gapStats" size="small">
        <el-table-column prop="category" label="安全分类" />
        <el-table-column prop="total" label="总数" width="70" />
        <el-table-column prop="符合" label="符合" width="70" />
        <el-table-column prop="部分符合" label="部分" width="70" />
        <el-table-column prop="不符合" label="不符合" width="80" />
        <el-table-column prop="未检查" label="未检查" width="80" />
        <el-table-column label="符合率" width="140">
          <template #default="{ row }">
            <el-progress :percentage="row.compliance_rate" :stroke-width="8" />
          </template>
        </el-table-column>
      </el-table>
    </el-dialog>

    <el-dialog v-model="aiVisible" title="AI 等保差距分析" width="720px">
      <div v-if="aiResult" class="ai-box">
        <div class="ai-row"><span class="k">差距总览</span><span>{{ aiResult.gap_summary || '-' }}</span></div>
        <div class="ai-row"><span class="k">薄弱分类</span>
          <span>{{ (aiResult.weak_categories || []).join('、') || '无' }}</span>
        </div>
        <div class="ai-row"><span class="k">不符合项</span><span>{{ aiResult.noncompliant_count ?? '-' }}</span></div>
        <div class="ai-row" v-if="aiResult.suggestions"><span class="k">整改建议</span>
          <ul><li v-for="(g, i) in aiResult.suggestions" :key="i">{{ g }}</li></ul>
        </div>
        <pre v-if="!aiResult.gap_summary" class="raw">{{ JSON.stringify(aiResult, null, 2) }}</pre>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { MagicStick } from '@element-plus/icons-vue'
import {
  listControls, updateControl, deleteControl, autoCheckControl, uploadEvidence, gapAnalysis, analyzeProject
} from '../../api/compliance'
import { CONTROL_STATUS_MAP } from '../../utils/format'

const route = useRoute()
const id = route.params.id
const tableRef = ref(null)
const project = ref({})
const controls = ref([])
const categories = ref([])
const loading = ref(false)
const analyzing = ref(false)
const filter = reactive({ category: '', status: '' })

const evalVisible = ref(false)
const current = ref({})
const evalForm = reactive({ status: '符合', risk_level: '低', result_detail: '' })

const gapVisible = ref(false)
const gapStats = ref([])
const aiVisible = ref(false)
const aiResult = ref(null)

const noncompliantCount = computed(() => controls.value.filter(c => ['不符合', '部分符合'].includes(c.status)).length)

const STATUS_TAG_TYPE = {
  符合: 'success',
  部分符合: 'warning',
  不符合: 'danger',
  无法判定: 'info',
  待人工确认: 'warning'
}

function statusType(s) {
  return STATUS_TAG_TYPE[s] || 'info'
}

function parseAuto(v) {
  if (!v) return {}
  if (typeof v === 'object') return v
  try {
    return JSON.parse(v)
  } catch {
    return {}
  }
}

// 状态筛选在本地完成，便于支持「待整改」这种多状态组合
const visibleControls = computed(() => {
  const s = filter.status
  if (!s) return controls.value
  if (s === '整改') return controls.value.filter(c => ['不符合', '部分符合'].includes(c.status))
  return controls.value.filter(c => c.status === s)
})

function quickFilter(v) {
  filter.status = v === 'all' ? '' : v
}

async function loadControls(silent = false) {
  if (!silent) loading.value = true
  try {
    const params = {}
    if (filter.category) params.category = filter.category
    const data = await listControls(id, params)
    project.value = data.project
    controls.value = data.items.map(c => ({ ...c, _detail: parseAuto(c.auto_result) }))
    if (!filter.category) categories.value = data.categories
  } finally {
    loading.value = false
  }
}

function openEvaluate(row) {
  current.value = row
  evalForm.status = ['符合', '部分符合', '不符合', '不适用'].includes(row.status) ? row.status : '符合'
  evalForm.risk_level = row.risk_level || '低'
  evalForm.result_detail = row.result_detail || ''
  evalVisible.value = true
}

async function submitEval() {
  await updateControl(current.value.id, evalForm)
  ElMessage.success('测评结果已提交')
  evalVisible.value = false
  loadControls()
}

async function doAutoCheck(row) {
  await autoCheckControl(row.id)
  ElMessage.success('已触发自动检查，正在逐项检测...')
  let done = false
  for (let i = 0; i < 40; i++) {
    await new Promise(r => setTimeout(r, 2000))
    await loadControls(true)
    const cur = controls.value.find(c => c.id === row.id)
    if (cur && cur.status !== '检查中') {
      done = true
      break
    }
  }
  if (done) {
    ElMessage.success('自动检查已完成，展开行查看符合/不符合明细')
  } else {
    ElMessage.warning('自动检查仍在执行，请稍后刷新查看')
  }
}

async function doUpload(row, file) {
  const fd = new FormData()
  fd.append('project_id', id)
  fd.append('control_id', row.id)
  fd.append('file', file)
  await uploadEvidence(fd)
  ElMessage.success('证据上传成功')
}

async function removeControl(row) {
  await ElMessageBox.confirm(
    `确认删除检查项「${row.control_code} ${row.control_name}」？其测评结果与证据记录将一并删除。`,
    '删除确认', { type: 'warning' })
  try {
    await deleteControl(row.id)
    ElMessage.success('检查项已删除')
    loadControls()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '删除失败')
  }
}

async function openGap() {
  const data = await gapAnalysis(id)
  gapStats.value = data.stats
  gapVisible.value = true
}

async function doAnalyze() {
  analyzing.value = true
  try {
    const res = await analyzeProject(id)
    aiResult.value = res.output
    aiVisible.value = true
  } finally {
    analyzing.value = false
  }
}

onMounted(loadControls)
</script>

<style scoped>
.title { font-weight: 600; font-size: 16px; }
.ml { margin-left: 8px; }
.mb { margin-bottom: 14px; }
.toolbar { display: flex; gap: 10px; margin-bottom: 12px; }
.mini { text-align: center; }
.mini .num { font-size: 24px; font-weight: 700; color: #409eff; }
.mini .num.danger { color: #f56c6c; }
.mini .label { font-size: 12px; color: #6b7280; }
.mini.clickable { cursor: pointer; transition: border-color .2s, box-shadow .2s; }
.mini.clickable:hover { border-color: #409eff; }
.mini.clickable.active { border-color: #409eff; box-shadow: 0 0 0 1px #409eff inset; }
.filter-hint { font-size: 12px; color: #6b7280; margin-left: 4px; }
.detail-link { margin-left: 6px; }
.detail-wrap { padding: 8px 16px 12px; background: #fafbfc; }
.detail-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.detail-title { font-weight: 600; }
.checked-at { font-size: 12px; color: #909399; margin-left: auto; }
.detail-tip { font-size: 12px; color: #b88230; background: #fdf6ec; border-radius: 4px; padding: 6px 10px; margin-bottom: 8px; }
.detail-row { display: flex; gap: 10px; font-size: 13px; line-height: 1.8; }
.detail-row .k { flex: 0 0 64px; color: #6b7280; }
.asset-block { margin-top: 10px; }
.asset-title { font-size: 13px; font-weight: 600; margin-bottom: 6px; display: flex; align-items: center; gap: 8px; }
.ai-box { display: flex; flex-direction: column; gap: 12px; font-size: 13px; line-height: 1.7; }
.ai-row { display: flex; gap: 10px; }
.ai-row .k { flex: 0 0 72px; color: #6b7280; }
.raw { background: #f9fafb; padding: 12px; border-radius: 8px; font-size: 12px; overflow: auto; }
</style>
