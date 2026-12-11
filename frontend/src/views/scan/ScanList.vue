<template>
  <div>
    <el-card shadow="never">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="任务名称" clearable style="width: 220px" @keyup.enter="load" />
        <el-select v-model="query.scan_type" placeholder="扫描类型" clearable style="width: 130px">
          <el-option label="网络扫描" value="network" />
          <el-option label="Web 扫描" value="web" />
          <el-option label="主机基线" value="host" />
        </el-select>
        <el-select v-model="query.status" placeholder="状态" clearable style="width: 130px">
          <el-option v-for="(v, k) in TASK_STATUS_MAP" :key="k" :label="v.label" :value="k" />
        </el-select>
        <el-button type="primary" @click="load">查询</el-button>
        <div class="spacer"></div>
        <el-button type="primary" :icon="Plus" @click="openCreate">新建任务</el-button>
      </div>

      <el-table :data="items" v-loading="loading" stripe>
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="name" label="任务名称" min-width="180" show-overflow-tooltip />
        <el-table-column prop="scan_type" label="类型" width="100" />
        <el-table-column prop="engine" label="引擎" width="130" />
        <el-table-column prop="task_mode" label="模式" width="90">
          <template #default="{ row }">{{ row.task_mode === 'scheduled' ? '定时' : '手动' }}</template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="TASK_STATUS_MAP[row.status]?.type || 'info'">
              {{ TASK_STATUS_MAP[row.status]?.label || row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="140">
          <template #default="{ row }">
            <el-progress :percentage="row.progress || 0" :stroke-width="10" />
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="160" />
        <el-table-column label="操作" width="250" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="$router.push(`/scans/${row.id}`)">详情</el-button>
            <el-button v-if="!['running', 'queued'].includes(row.status)" link type="success" @click="start(row)">启动</el-button>
            <el-button v-else link type="warning" @click="stop(row)">停止</el-button>
            <el-button link type="danger" :disabled="['running', 'queued'].includes(row.status)"
                       @click="remove(row)">删除</el-button>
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

    <el-dialog v-model="createVisible" title="新建扫描任务" width="620px">
      <el-form ref="formRef" :model="form" label-width="100px">
        <el-form-item label="任务名称" prop="name" :rules="[{ required: true, message: '请输入任务名称' }]">
          <el-input v-model="form.name" />
        </el-form-item>
        <el-form-item label="扫描类型">
          <el-radio-group v-model="form.scan_type" @change="onTypeChange">
            <el-radio-button value="network">网络扫描</el-radio-button>
            <el-radio-button value="web">Web 扫描</el-radio-button>
            <el-radio-button value="host">主机基线</el-radio-button>
            <el-radio-button value="os">主机漏洞</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="扫描引擎">
          <el-select v-model="form.engine" style="width: 100%">
            <el-option v-for="e in engines" :key="e.id" :label="`${e.name} (${e.engine_type})`" :value="e.engine_type" />
          </el-select>
          <div class="hint">未检测到外部引擎时自动降级为内置引擎</div>
        </el-form-item>
        <el-form-item label="扫描策略">
          <el-select v-model="form.policy_id" clearable style="width: 100%">
            <el-option v-for="p in policies" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标">
          <el-select v-model="form.asset_ids" multiple filterable placeholder="选择已登记资产" style="width: 100%">
            <el-option v-for="a in assets" :key="a.id" :label="`${a.name} (${a.authorized ? '已授权' : '未授权'})`" :value="a.id" />
          </el-select>
          <div class="hint">仅可扫描已登记且已授权的资产</div>
        </el-form-item>
        <el-form-item label="执行模式">
          <el-radio-group v-model="form.task_mode">
            <el-radio value="manual">手动</el-radio>
            <el-radio value="scheduled">定时</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="form.task_mode === 'scheduled'" label="Cron">
          <el-input v-model="form.schedule" placeholder="如 0 2 * * *（每天 2 点）" />
        </el-form-item>
        <el-form-item label="任务优先级">
          <el-select v-model="form.priority" style="width: 200px">
            <el-option label="1 - 最高（紧急）" :value="1" />
            <el-option label="3 - 高" :value="3" />
            <el-option label="5 - 普通（默认）" :value="5" />
            <el-option label="7 - 低" :value="7" />
            <el-option label="10 - 最低" :value="10" />
          </el-select>
          <div class="hint">数值越小越优先，Worker 优先消费高优先级任务</div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" @click="create">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { listScans, createScan, deleteScan, startScan, stopScan, listEngines, listPolicies } from '../../api/scan'
import { listAssets } from '../../api/asset'
import { TASK_STATUS_MAP } from '../../utils/format'

const items = ref([])
const total = ref(0)
const loading = ref(false)
const query = reactive({ page: 1, page_size: 20, keyword: '', scan_type: '', status: '' })

const engines = ref([])
const policies = ref([])
const assets = ref([])
const createVisible = ref(false)
const formRef = ref()
const form = reactive({
  name: '', scan_type: 'network', engine: 'builtin_port', policy_id: null,
  asset_ids: [], task_mode: 'manual', schedule: '', priority: 5
})

const TYPE_ENGINE = { network: 'builtin_port', web: 'builtin_web', host: 'linux_baseline', os: 'os_vuln' }
let timer = null

async function load() {
  loading.value = true
  try {
    const data = await listScans(query)
    items.value = data.items
    total.value = data.total
  } finally {
    loading.value = false
  }
}

function onTypeChange(t) {
  form.engine = TYPE_ENGINE[t] || 'builtin_port'
}

async function openCreate() {
  createVisible.value = true
  if (!engines.value.length) {
    const [es, ps, as] = await Promise.all([listEngines(), listPolicies(), listAssets({ page: 1, page_size: 200 })])
    engines.value = es
    policies.value = ps
    assets.value = as.items
  }
}

async function create() {
  await formRef.value.validate()
  await createScan(form)
  ElMessage.success('任务已创建')
  createVisible.value = false
  Object.assign(form, { name: '', scan_type: 'network', engine: 'builtin_port', policy_id: null, asset_ids: [], task_mode: 'manual', schedule: '' })
  load()
}

async function start(row) {
  await startScan(row.id)
  ElMessage.success('扫描任务已启动')
  load()
}

async function stop(row) {
  await stopScan(row.id)
  ElMessage.success('已发送停止指令')
  load()
}

async function remove(row) {
  await ElMessageBox.confirm(
    `确认删除扫描任务「${row.name}」？该任务的扫描结果将一并删除，且不可恢复。`,
    '删除确认', { type: 'warning' })
  try {
    await deleteScan(row.id)
    ElMessage.success('扫描任务已删除')
    load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '删除失败')
  }
}

onMounted(() => {
  load()
  timer = setInterval(() => {
    if (items.value.some(i => ['running', 'queued'].includes(i.status))) load()
  }, 5000)
})

onBeforeUnmount(() => clearInterval(timer))
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 14px; flex-wrap: wrap; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.hint { font-size: 12px; color: #9ca3af; margin-top: 4px; }
</style>
