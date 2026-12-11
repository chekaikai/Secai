<template>
  <div>
    <el-card shadow="never">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="名称 / IP / 域名 / URL" clearable
                  style="width: 240px" @keyup.enter="load" />
        <el-select v-model="query.asset_type" placeholder="资产类型" clearable style="width: 130px">
          <el-option label="IP" value="ip" />
          <el-option label="域名" value="domain" />
          <el-option label="URL" value="url" />
        </el-select>
        <el-select v-model="query.authorized" placeholder="授权状态" clearable style="width: 130px">
          <el-option label="已授权" :value="true" />
          <el-option label="未授权" :value="false" />
        </el-select>
        <el-button type="primary" @click="load">查询</el-button>
        <div class="spacer"></div>
        <el-button type="primary" :icon="Plus" @click="openCreate">新增资产</el-button>
        <el-button :icon="Upload" @click="importVisible = true">批量导入</el-button>
      </div>

      <el-table :data="items" v-loading="loading" stripe>
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column label="资产名称" min-width="180" show-overflow-tooltip>
          <template #default="{ row }">
            <el-button link type="primary" class="name-link" @click="openDetail(row)">{{ row.name }}</el-button>
          </template>
        </el-table-column>
        <el-table-column prop="asset_type" label="类型" width="90">
          <template #default="{ row }">
            <el-tag size="small">{{ row.asset_type.toUpperCase() }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="地址" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ row.ip_address || row.domain || row.url || '-' }}</template>
        </el-table-column>
        <el-table-column prop="owner" label="负责人" width="110" />
        <el-table-column prop="department" label="部门" width="120" />
        <el-table-column prop="importance" label="重要性" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.importance === 'high' ? 'danger' : row.importance === 'medium' ? 'warning' : 'info'">
              {{ { high: '高', medium: '中', low: '低' }[row.importance] || row.importance }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="在线状态" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTagType(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="授权" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.authorized ? 'success' : 'info'">
              {{ row.authorized ? '已授权' : '未授权' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="凭据" width="80">
          <template #default="{ row }">
            <el-tag v-if="row.has_credential" size="small" type="success">已配置</el-tag>
            <el-tag v-else size="small" type="info">无</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="160" />
        <el-table-column label="操作" width="210" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openDetail(row)">详情</el-button>
            <el-button link type="primary" @click="openEdit(row)">编辑</el-button>
            <el-button link type="success" :loading="checkingId === row.id"
                       @click="checkOnline(row)">检测</el-button>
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

    <el-dialog v-model="dialogVisible" :title="form.id ? '编辑资产' : '新增资产'" width="560px">
      <el-form ref="formRef" :model="form" label-width="90px">
        <el-form-item label="资产类型" prop="asset_type" :rules="[{ required: true, message: '请选择类型' }]">
          <el-select v-model="form.asset_type" :disabled="!!form.id" style="width: 100%">
            <el-option label="IP" value="ip" />
            <el-option label="域名" value="domain" />
            <el-option label="URL" value="url" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="form.asset_type === 'ip'" label="IP 地址">
          <el-input v-model="form.ip_address" placeholder="如 192.168.1.10" />
        </el-form-item>
        <el-form-item v-if="form.asset_type === 'domain'" label="域名">
          <el-input v-model="form.domain" placeholder="如 www.example.com" />
        </el-form-item>
        <el-form-item v-if="form.asset_type === 'url'" label="URL">
          <el-input v-model="form.url" placeholder="如 https://www.example.com" />
        </el-form-item>
        <el-form-item label="名称">
          <el-input v-model="form.name" placeholder="留空则自动使用地址" />
        </el-form-item>
        <el-form-item label="负责人"><el-input v-model="form.owner" /></el-form-item>
        <el-form-item label="所属部门"><el-input v-model="form.department" /></el-form-item>
        <el-form-item label="重要性">
          <el-select v-model="form.importance" style="width: 100%">
            <el-option label="高" value="high" />
            <el-option label="中" value="medium" />
            <el-option label="低" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描授权">
          <el-switch v-model="form.authorized" active-text="已授权" inactive-text="未授权" />
        </el-form-item>
        <el-divider content-position="left">登录凭据（可选，用于认证类检测）</el-divider>
        <el-form-item label="凭据类型">
          <el-select v-model="form.login_type" clearable placeholder="选择协议类型" style="width: 100%">
            <el-option label="SSH" value="ssh" />
            <el-option label="RDP 远程桌面" value="rdp" />
            <el-option label="数据库" value="database" />
            <el-option label="Web 管理后台" value="web" />
            <el-option label="其他" value="other" />
          </el-select>
        </el-form-item>
        <el-form-item label="账号">
          <el-input v-model="form.login_user" placeholder="登录用户名，可留空" autocomplete="off" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="form.login_password" type="password" show-password
                    :placeholder="form.id && hasCredential ? '已保存（留空保持不变，输入新值则覆盖）' : '登录密码，可留空'"
                    autocomplete="new-password" />
        </el-form-item>
        <el-alert v-if="form.id && hasCredential" type="info" :closable="false"
                  title="该资产已保存登录凭据（密码加密存储）。如需清除密码，请输入单个空格。" />
        <el-form-item label="备注"><el-input v-model="form.description" type="textarea" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" @click="save">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="importVisible" title="批量导入资产" width="560px">
      <el-alert type="info" :closable="false" class="mb"
                title="每行一个目标，支持 IP、域名、URL；重复目标会自动跳过。" />
      <el-input v-model="importText" type="textarea" :rows="8" placeholder="192.168.1.10&#10;www.example.com&#10;https://demo.example.com" />
      <el-checkbox v-model="importForm.authorized" class="mt">导入后标记为已授权</el-checkbox>
      <template #footer>
        <el-button @click="importVisible = false">取消</el-button>
        <el-button type="primary" @click="doImport">导入</el-button>
      </template>
    </el-dialog>

    <el-drawer v-model="detailVisible" title="资产详情" size="620px">
      <template v-if="detail">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="名称">{{ detail.name }}</el-descriptions-item>
          <el-descriptions-item label="类型">{{ detail.asset_type }}</el-descriptions-item>
          <el-descriptions-item label="地址">{{ detail.ip_address || detail.domain || detail.url }}</el-descriptions-item>
          <el-descriptions-item label="在线状态">
            <el-tag size="small" :type="statusTagType(detail.status)">{{ statusLabel(detail.status) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="操作系统">{{ detail.os_info || '-' }}</el-descriptions-item>
          <el-descriptions-item label="授权">{{ detail.authorized ? '已授权' : '未授权' }}</el-descriptions-item>
          <el-descriptions-item label="负责人">{{ detail.owner || '-' }}</el-descriptions-item>
          <el-descriptions-item label="部门">{{ detail.department || '-' }}</el-descriptions-item>
        </el-descriptions>
        <h4>开放服务 / 端口</h4>
        <el-table :data="detail.services" size="small">
          <el-table-column prop="port" label="端口" width="80" />
          <el-table-column prop="protocol" label="协议" width="80" />
          <el-table-column prop="service_name" label="服务" />
          <el-table-column prop="version" label="版本" />
        </el-table>
        <h4>关联漏洞</h4>
        <el-table :data="detail.vulnerabilities" size="small">
          <el-table-column prop="title" label="漏洞" show-overflow-tooltip />
          <el-table-column prop="severity" label="等级" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="severityType(row.severity)">{{ severityLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="90" />
        </el-table>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Upload } from '@element-plus/icons-vue'
import { listAssets, getAsset, createAsset, updateAsset, deleteAsset, batchImport, checkAsset } from '../../api/asset'
import { severityLabel, severityType } from '../../utils/format'

const items = ref([])
const total = ref(0)
const loading = ref(false)
const query = reactive({ page: 1, page_size: 20, keyword: '', asset_type: '', authorized: null })

const dialogVisible = ref(false)
const formRef = ref()
const emptyForm = () => ({
  id: null, asset_type: 'ip', name: '', ip_address: '', domain: '', url: '',
  owner: '', department: '', importance: 'medium', authorized: false, description: '',
  login_user: '', login_password: '', login_type: ''
})
const form = reactive(emptyForm())
const hasCredential = ref(false)

const importVisible = ref(false)
const importText = ref('')
const importForm = reactive({ authorized: true })

const detailVisible = ref(false)
const detail = ref(null)
const checkingId = ref(null)

const STATUS_MAP = {
  online: { label: '在线', type: 'success' },
  offline: { label: '离线', type: 'info' },
  unknown: { label: '未知', type: 'warning' }
}
function statusLabel(s) { return STATUS_MAP[s]?.label || '未知' }
function statusTagType(s) { return STATUS_MAP[s]?.type || 'warning' }

async function checkOnline(row) {
  checkingId.value = row.id
  try {
    const res = await checkAsset(row.id)
    ElMessage.success(`检测完成：${statusLabel(res.status)}`)
    load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '检测失败')
  } finally {
    checkingId.value = null
  }
}

async function load() {
  loading.value = true
  try {
    const params = { ...query }
    if (params.authorized === null || params.authorized === '') delete params.authorized
    const data = await listAssets(params)
    items.value = data.items
    total.value = data.total
  } finally {
    loading.value = false
  }
}

function openCreate() {
  Object.assign(form, emptyForm())
  hasCredential.value = false
  dialogVisible.value = true
}

function openEdit(row) {
  Object.assign(form, emptyForm(), row)
  // 密码不回显；编辑时留空 = 保持不变
  form.login_password = ''
  hasCredential.value = !!row.has_credential
  dialogVisible.value = true
}

async function save() {
  await formRef.value.validate()
  const payload = { ...form }
  if (form.id) {
    // 编辑模式：留空表示保持不变；单个空格表示清除
    if (payload.login_password === '') delete payload.login_password
    else if (payload.login_password === ' ') payload.login_password = ''
  } else if (payload.login_password === '') {
    delete payload.login_password
  }
  if (payload.login_user === '') delete payload.login_user
  if (payload.login_type === '') delete payload.login_type
  if (form.id) {
    await updateAsset(form.id, payload)
    ElMessage.success('已更新')
  } else {
    await createAsset(payload)
    ElMessage.success('已创建')
  }
  dialogVisible.value = false
  load()
}

async function remove(row) {
  await ElMessageBox.confirm(`确认删除资产「${row.name}」？`, '提示', { type: 'warning' })
  await deleteAsset(row.id)
  ElMessage.success('已删除')
  load()
}

async function doImport() {
  const targets = importText.value.split(/\n|,/).map(s => s.trim()).filter(Boolean)
  if (!targets.length) return ElMessage.warning('请输入目标')
  const res = await batchImport({ targets, authorized: importForm.authorized })
  ElMessage.success(`导入 ${res.imported.length} 条，跳过 ${res.skipped.length} 条`)
  importVisible.value = false
  importText.value = ''
  load()
}

async function openDetail(row) {
  detail.value = await getAsset(row.id)
  detailVisible.value = true
}

onMounted(load)
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 14px; flex-wrap: wrap; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.mb { margin-bottom: 12px; }
.mt { margin-top: 12px; }
h4 { margin: 18px 0 8px; }
.name-link { padding: 0; height: auto; font-size: inherit; }
</style>
