<template>
  <div>
    <el-card shadow="never">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="搜索漏洞标题/负责人" clearable style="width: 230px" @keyup.enter="load" @clear="load" />
        <el-select v-model="query.status" placeholder="整改状态" clearable style="width: 140px" @change="load">
          <el-option label="待整改" value="pending" />
          <el-option label="整改中" value="in_progress" />
          <el-option label="待复测" value="verifying" />
          <el-option label="已关闭" value="closed" />
        </el-select>
        <el-checkbox v-model="query.overdue" @change="load">只看逾期</el-checkbox>
        <div class="spacer"></div>
        <el-tag :type="overdueCount ? 'danger' : 'info'" effect="dark">{{ overdueCount }} 个逾期整改任务</el-tag>
      </div>

      <el-table :data="items" v-loading="loading" stripe>
        <el-table-column label="漏洞" min-width="240" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="vuln-title">{{ row.vuln_title }}</span>
            <div class="sub">{{ row.vuln_id_code }}<el-tag size="small" :type="sevType(row.severity)" class="sev">{{ sevLabel(row.severity) }}</el-tag></div>
          </template>
        </el-table-column>
        <el-table-column label="资产" width="170">
          <template #default="{ row }">
            {{ row.asset_name }}<div class="sub">{{ row.asset_ip || '-' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="负责人" width="110" prop="assignee_name">
          <template #default="{ row }">{{ row.assignee_name || '-' }}</template>
        </el-table-column>
        <el-table-column label="整改期限" width="150">
          <template #default="{ row }">
            <span :class="{ 'overdue-text': row.is_overdue }">{{ row.deadline || '-' }}</span>
            <el-tag v-if="row.is_overdue" size="small" type="danger" class="sub">已逾期</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="230" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="goVuln(row)">漏洞详情</el-button>
            <template v-if="row.status === 'pending' || row.status === 'in_progress'">
              <el-button link type="warning" size="small" @click="changeStatus(row, 'verifying')">提交复测</el-button>
            </template>
            <template v-if="row.status !== 'closed'">
              <el-button link type="success" size="small" @click="changeStatus(row, 'closed')">完成关闭</el-button>
            </template>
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
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { listRemediations, updateRemediation } from '../../api/vulnerability'

const router = useRouter()
const items = ref([])
const total = ref(0)
const loading = ref(false)
const overdueCount = ref(0)
const query = reactive({ page: 1, page_size: 20, keyword: '', status: '', overdue: false })

const STATUS = {
  pending: '待整改', in_progress: '整改中', verifying: '待复测', closed: '已关闭'
}
const SEV = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示' }

function statusLabel(s) { return STATUS[s] || s }
function statusType(s) {
  return { pending: 'warning', in_progress: 'primary', verifying: 'info', closed: 'success' }[s] || 'info'
}
function sevLabel(s) { return SEV[s] || s }
function sevType(s) {
  return { critical: 'danger', high: 'danger', medium: 'warning', low: 'info', info: 'info' }[s] || 'info'
}

async function load() {
  loading.value = true
  try {
    const data = await listRemediations(query)
    items.value = data.items
    total.value = data.total
    overdueCount.value = (await listRemediations({ page: 1, page_size: 1, overdue: true })).total
  } finally {
    loading.value = false
  }
}

function goVuln(row) {
  router.push(`/vulnerabilities/${row.vuln_db_id}`)
}

async function changeStatus(row, status) {
  await updateRemediation(row.id, { status })
  ElMessage.success(status === 'closed' ? '整改任务已关闭' : '状态已更新')
  load()
}

onMounted(load)
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 14px; flex-wrap: wrap; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.vuln-title { color: #e6f3ff; }
.sub { font-size: 12px; color: #7fa3c8; margin-top: 2px; }
.sub .sev { margin-left: 6px; }
.overdue-text { color: #ff7875; font-weight: bold; }
</style>
