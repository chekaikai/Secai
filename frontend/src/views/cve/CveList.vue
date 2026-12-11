<template>
  <div>
    <el-row :gutter="12" class="mb">
      <el-col :span="4">
        <el-card shadow="never" class="mini"><div class="num">{{ stats.total }}</div><div class="label">CVE 总数</div></el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="never" class="mini"><div class="num sev-critical">{{ stats.by_severity?.critical || 0 }}</div><div class="label">严重</div></el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="never" class="mini"><div class="num sev-high">{{ stats.by_severity?.high || 0 }}</div><div class="label">高危</div></el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="never" class="mini"><div class="num">{{ stats.with_cpe }}</div><div class="label">含受影响组件</div></el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never" class="mini">
          <div class="sync-row">
            <div>
              <div class="num small">{{ stats.last_sync || '未同步' }}</div>
              <div class="label">最近同步时间</div>
            </div>
            <div class="sync-actions">
              <el-button size="small" :loading="syncing" @click="doSync">增量同步</el-button>
              <el-button size="small" @click="openSources">同步源</el-button>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="CVE 编号 / 关键词" clearable
                  style="width: 240px" @keyup.enter="search" @clear="search" />
        <el-select v-model="query.severity" placeholder="等级" clearable style="width: 120px" @change="search">
          <el-option label="严重" value="critical" />
          <el-option label="高危" value="high" />
          <el-option label="中危" value="medium" />
          <el-option label="低危" value="low" />
        </el-select>
        <el-select v-model="query.year" placeholder="年份" clearable style="width: 110px" @change="search">
          <el-option v-for="y in years" :key="y.year" :label="`${y.year} (${y.count})`" :value="y.year" />
        </el-select>
        <el-select v-model="query.sort" style="width: 130px" @change="search">
          <el-option label="按发布时间" value="published" />
          <el-option label="按 CVSS 评分" value="cvss" />
        </el-select>
        <el-checkbox v-model="query.has_cpe" @change="search">仅看含受影响组件</el-checkbox>
        <el-button type="primary" @click="search">查询</el-button>
      </div>

      <el-table :data="items" v-loading="loading" stripe @row-click="openDetail">
        <el-table-column prop="cve_id" label="CVE 编号" width="170" />
        <el-table-column prop="title" label="标题" min-width="300" show-overflow-tooltip />
        <el-table-column label="等级" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="sevType(row.severity)">{{ sevLabel(row.severity) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="CVSS" width="80">
          <template #default="{ row }">
            <span :class="cvssClass(row.cvss_v3_score)">{{ row.cvss_v3_score ?? '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="cwe_ids" label="CWE" width="140" show-overflow-tooltip />
        <el-table-column prop="published_at" label="发布时间" width="120" />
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

    <el-drawer v-model="detailVisible" :title="detail?.cve_id" size="640px">
      <div v-if="detail" class="detail">
        <h3 class="detail-title">{{ detail.title }}</h3>
        <div class="detail-tags">
          <el-tag :type="sevType(detail.severity)">{{ sevLabel(detail.severity) }}</el-tag>
          <el-tag type="info">CVSS {{ detail.cvss_v3_score ?? '-' }}</el-tag>
          <el-tag v-if="detail.cwe_ids" type="info">{{ detail.cwe_ids }}</el-tag>
          <el-tag type="info">发布 {{ detail.published_at || '-' }}</el-tag>
        </div>

        <h4>漏洞描述</h4>
        <div class="text-block">{{ detail.description || '暂无描述' }}</div>

        <h4 v-if="detail.cvss_v3_vector">CVSS 向量</h4>
        <el-tag v-if="detail.cvss_v3_vector" type="info" class="vector">{{ detail.cvss_v3_vector }}</el-tag>

        <h4>受影响组件（CPE）</h4>
        <el-table v-if="detail.affected_cpes?.length" :data="detail.affected_cpes" size="small" border>
          <el-table-column prop="vendor" label="厂商" width="140" />
          <el-table-column prop="product" label="产品" width="180" />
          <el-table-column label="版本范围">
            <template #default="{ row }">
              {{ row.version_start || '*' }} ~ {{ row.version_end || '*' }}
            </template>
          </el-table-column>
        </el-table>
        <el-empty v-else description="暂无受影响组件数据（接入 NVD 全量后自动补全）" :image-size="60" />

        <h4>平台内关联漏洞（{{ detail.platform_vuln_count }}）</h4>
        <el-table v-if="detail.platform_vulns?.length" :data="detail.platform_vulns" size="small" border>
          <el-table-column prop="vuln_id" label="漏洞编号" width="150" />
          <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
          <el-table-column prop="asset_name" label="资产" width="140" />
          <el-table-column label="操作" width="80">
            <template #default="{ row }">
              <el-button link type="primary" size="small"
                         @click="$router.push(`/vulnerabilities/${row.id}`)">查看</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-empty v-else description="平台内暂无该 CVE 的扫描结果" :image-size="60" />

        <h4>参考链接</h4>
        <ul class="refs">
          <li v-for="(r, i) in detail.refs || []" :key="i">
            <a :href="r" target="_blank" rel="noopener">{{ r }}</a>
          </li>
        </ul>
        <el-empty v-if="!detail.refs?.length" description="暂无参考链接" :image-size="60" />
      </div>
    </el-drawer>

    <el-dialog v-model="sourcesVisible" title="CVE 同步源" width="920px">
      <el-alert type="info" :closable="false" class="mb"
                title="支持 NVD 兼容接口与通用 JSON 接口。已预置 CNNVD 国家漏洞库；CNNVD 需在「额外请求头」配置 appKey/签名，企业内网漏洞库可直接替换为内网 JSON 地址。默认源用于首页「增量同步」。" />
      <el-table :data="sources" size="small" border v-loading="sourcesLoading">
        <el-table-column prop="name" label="名称" width="150" />
        <el-table-column label="类型" width="80">
          <template #default="{ row }">{{ row.source_type === 'nvd' ? 'NVD' : 'JSON' }}</template>
        </el-table-column>
        <el-table-column prop="base_url" label="同步地址" min-width="240" show-overflow-tooltip />
        <el-table-column label="状态" width="96">
          <template #default="{ row }">
            <el-button link size="small"
                       :type="row.enabled ? 'danger' : 'success'"
                       :loading="togglingId === row.id"
                       @click="toggleSource(row)">
              {{ row.enabled ? '停止' : '启动' }}
            </el-button>
          </template>
        </el-table-column>
        <el-table-column label="默认" width="70">
          <template #default="{ row }">
            <el-tag v-if="row.is_default" size="small" type="warning">默认</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="last_sync_at" label="最近同步" width="160">
          <template #default="{ row }">{{ row.last_sync_at || '-' }}</template>
        </el-table-column>
        <el-table-column label="操作" width="250" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" :disabled="!row.enabled || !row.base_url"
                       @click="syncNow(row, 'delta')">增量</el-button>
            <el-button link type="primary" size="small" :disabled="!row.enabled || !row.base_url"
                       @click="syncNow(row, 'full')">全量</el-button>
            <el-button link size="small" :disabled="!row.base_url" @click="testSrc(row)">测试</el-button>
            <el-button link type="primary" size="small" @click="openEditSource(row)">编辑</el-button>
            <el-button link type="danger" size="small" :disabled="row.is_default"
                       @click="removeSource(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="sourcesVisible = false">关闭</el-button>
        <el-button type="primary" @click="openEditSource()">新增同步源</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="editVisible" :title="sourceForm.id ? '编辑同步源' : '新增同步源'" width="680px">
      <el-form :model="sourceForm" label-width="120px">
        <el-form-item label="名称"><el-input v-model="sourceForm.name" placeholder="如 国内 CVE 镜像" /></el-form-item>
        <el-form-item label="接口类型">
          <el-select v-model="sourceForm.source_type" style="width: 220px">
            <el-option label="NVD 兼容接口" value="nvd" />
            <el-option label="通用 JSON 接口" value="json" />
          </el-select>
        </el-form-item>
        <el-form-item label="同步地址">
          <el-input v-model="sourceForm.base_url" placeholder="https://example.com/api/cve" />
        </el-form-item>
        <el-form-item label="API Key">
          <el-input v-model="sourceForm.api_key" show-password
                    :placeholder="sourceForm.api_key_set ? '已配置，留空表示不修改' : '可选，用于鉴权'" />
        </el-form-item>
        <el-form-item label="Key 请求头">
          <el-input v-model="sourceForm.api_key_header" placeholder="apiKey" />
        </el-form-item>
        <el-form-item label="额外请求头">
          <el-input v-model="sourceForm.headers" type="textarea" :rows="2"
                    placeholder='JSON，如 {"Authorization":"Bearer xxx"}' />
        </el-form-item>
        <template v-if="sourceForm.source_type === 'json'">
          <el-form-item label="分页参数">
            <div class="inline">
              <el-input v-model="sourceForm.page_param" placeholder="page" style="width: 130px" />
              <el-input v-model="sourceForm.size_param" placeholder="page_size" style="width: 130px" />
              <el-input-number v-model="sourceForm.page_size" :min="1" :max="5000" controls-position="right" style="width: 150px" />
            </div>
          </el-form-item>
          <el-form-item label="增量时间参数">
            <el-input v-model="sourceForm.since_param" placeholder="如 modified_since，留空则增量等同全量" />
          </el-form-item>
          <el-form-item label="结果数组路径">
            <el-input v-model="sourceForm.items_path" placeholder="如 data.list" />
          </el-form-item>
          <el-form-item label="总数字段路径">
            <el-input v-model="sourceForm.total_path" placeholder="如 data.total" />
          </el-form-item>
        </template>
        <el-form-item label="启用">
          <el-switch v-model="sourceForm.enabled" />
          <span class="hint-inline">设为默认源</span>
          <el-switch v-model="sourceForm.is_default" />
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="sourceForm.description" type="textarea" :rows="2" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">取消</el-button>
        <el-button type="primary" @click="saveSource">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox, ElLoading } from 'element-plus'
import { listCve, cveStats, getCve, syncCve, listCveSources, createCveSource, updateCveSource, deleteCveSource, testCveSource, syncCveSource } from '../../api/cve'

const route = useRoute()
const items = ref([])
const total = ref(0)
const loading = ref(false)
const syncing = ref(false)
const stats = ref({})
const years = ref([])
const detailVisible = ref(false)
const detail = ref(null)

// 同步源管理
const sourcesVisible = ref(false)
const sources = ref([])
const sourcesLoading = ref(false)
const editVisible = ref(false)
const EMPTY_SOURCE = {
  id: null, name: '', source_type: 'json', base_url: '', api_key: '',
  api_key_set: false, api_key_header: 'apiKey', headers: '',
  page_param: 'page', size_param: 'page_size', page_size: 2000,
  since_param: 'modified_since', items_path: 'data.list', total_path: 'data.total',
  enabled: true, is_default: false, description: ''
}
const sourceForm = reactive({ ...EMPTY_SOURCE })
const togglingId = ref(null)

const query = reactive({
  page: 1, page_size: 20, keyword: '', severity: '', year: null,
  has_cpe: false, sort: 'published'
})

const SEV = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示' }
function sevLabel(s) { return SEV[s] || s || '-' }
function sevType(s) {
  return { critical: 'danger', high: 'danger', medium: 'warning', low: 'info' }[s] || 'info'
}
function cvssClass(v) {
  if (v == null) return ''
  if (v >= 9) return 'sev-critical'
  if (v >= 7) return 'sev-high'
  if (v >= 4) return 'sev-medium'
  return ''
}

async function load() {
  loading.value = true
  try {
    const data = await listCve(query)
    items.value = data.items
    total.value = data.total
  } finally { loading.value = false }
}

async function loadStats() {
  stats.value = await cveStats()
  years.value = stats.value.by_year || []
}

function search() {
  query.page = 1
  load()
}

async function openDetail(row) {
  detail.value = await getCve(row.cve_id)
  detailVisible.value = true
}

async function doSync() {
  syncing.value = true
  try {
    const res = await syncCve('delta', { days: 7 })
    if (res.error) ElMessage.warning(`同步失败：${res.error}`)
    else ElMessage.success(`增量同步完成，更新 ${res.saved ?? 0} 条`)
    await loadStats()
    load()
  } catch (e) {
    ElMessage.error('同步失败，请检查网络或 NVD_API_KEY 配置')
  } finally { syncing.value = false }
}

onMounted(() => {
  if (route.query.keyword) query.keyword = String(route.query.keyword)
  load()
  loadStats()
})

async function openSources() {
  sourcesVisible.value = true
  await loadSources()
}

async function loadSources() {
  sourcesLoading.value = true
  try { sources.value = await listCveSources() }
  finally { sourcesLoading.value = false }
}

function openEditSource(row) {
  if (row) {
    Object.assign(sourceForm, { ...EMPTY_SOURCE, ...row, api_key: '' })
  } else {
    Object.assign(sourceForm, { ...EMPTY_SOURCE })
  }
  editVisible.value = true
}

async function saveSource() {
  if (!sourceForm.name.trim()) return ElMessage.warning('请输入名称')
  if (!sourceForm.base_url.trim()) return ElMessage.warning('请输入同步地址')
  const payload = { ...sourceForm }
  delete payload.id
  try {
    if (sourceForm.id) await updateCveSource(sourceForm.id, payload)
    else await createCveSource(payload)
    ElMessage.success('已保存')
    editVisible.value = false
    await loadSources()
    loadStats()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '保存失败')
  }
}

async function removeSource(row) {
  await ElMessageBox.confirm(`确认删除同步源「${row.name}」？`, '提示', { type: 'warning' })
  await deleteCveSource(row.id)
  ElMessage.success('已删除')
  loadSources()
}

async function testSrc(row) {
  const res = await testCveSource(row.id)
  if (res.ok) ElMessage.success(res.message + (res.sample ? `（示例 ${res.sample}）` : ''))
  else ElMessage.error(res.message || '连接失败')
}

async function toggleSource(row) {
  const next = !row.enabled
  togglingId.value = row.id
  try {
    await updateCveSource(row.id, { enabled: next })
    ElMessage.success(next ? `已启动「${row.name}」` : `已停止「${row.name}」`)
    await loadSources()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '操作失败')
  } finally {
    togglingId.value = null
  }
}

async function syncNow(row, mode) {
  const label = mode === 'full' ? '全量' : '增量'
  await ElMessageBox.confirm(
    `确认对「${row.name}」执行${label}同步？全量同步数据量大、耗时长。`,
    `${label}同步`, { type: 'warning' })
  const loading = ElLoading.service({ text: `正在${label}同步，请稍候…` })
  try {
    const res = await syncCveSource(row.id, mode)
    ElMessage.success(`${label}同步完成，更新 ${res.saved ?? 0} 条，库中共 ${res.total ?? '-'} 条`)
    await loadSources()
    loadStats()
    load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '同步失败')
  } finally {
    loading.close()
  }
}
</script>

<style scoped>
.mb { margin-bottom: 12px; }
.mini { text-align: center; }
.mini .num { font-size: 24px; font-weight: 700; color: #e6f3ff; }
.mini .num.small { font-size: 14px; }
.mini .label { font-size: 12px; color: #7fa3c8; margin-top: 4px; }
.sync-row { display: flex; align-items: center; justify-content: space-between; }
.sync-actions { display: flex; gap: 6px; }
.inline { display: flex; gap: 8px; align-items: center; }
.hint-inline { margin: 0 8px 0 16px; font-size: 12px; color: #7fa3c8; }
.sev-critical { color: #ff4d4f; }
.sev-high { color: #ff7a45; }
.sev-medium { color: #faad14; }
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
.pager { margin-top: 14px; justify-content: flex-end; }
.detail-title { margin: 0 0 12px; font-size: 16px; }
.detail-tags { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
h4 { margin: 18px 0 8px; color: #374151; }
.text-block { color: #4b5563; line-height: 1.7; white-space: pre-wrap; }
.vector { margin-bottom: 4px; }
.refs { margin: 0; padding-left: 18px; }
.refs li { font-size: 12px; margin-bottom: 4px; word-break: break-all; }
</style>
