<template>
  <div v-loading="loading">
    <el-page-header @back="$router.push('/scans')" class="mb">
      <template #content>
        <span class="title">{{ task.name }}</span>
        <el-tag size="small" :type="TASK_STATUS_MAP[task.status]?.type || 'info'" class="ml">
          {{ TASK_STATUS_MAP[task.status]?.label || task.status }}
        </el-tag>
      </template>
      <template #extra>
        <el-button v-if="!['running', 'queued'].includes(task.status)" type="success" @click="start">启动扫描</el-button>
        <el-button v-else type="warning" @click="stop">停止扫描</el-button>
      </template>
    </el-page-header>

    <el-row :gutter="16">
      <el-col :span="14">
        <el-card shadow="never">
          <template #header>任务信息</template>
          <el-descriptions :column="2" border>
            <el-descriptions-item label="任务 ID">{{ task.id }}</el-descriptions-item>
            <el-descriptions-item label="扫描类型">{{ task.scan_type }}</el-descriptions-item>
            <el-descriptions-item label="引擎">{{ task.engine }}</el-descriptions-item>
            <el-descriptions-item label="执行模式">{{ task.task_mode }}</el-descriptions-item>
            <el-descriptions-item label="Cron">{{ task.schedule || '-' }}</el-descriptions-item>
            <el-descriptions-item label="创建时间">{{ task.created_at }}</el-descriptions-item>
            <el-descriptions-item label="开始时间">{{ task.started_at || '-' }}</el-descriptions-item>
            <el-descriptions-item label="结束时间">{{ task.finished_at || '-' }}</el-descriptions-item>
          </el-descriptions>
          <div class="progress-box">
            <span>扫描进度</span>
            <el-progress :percentage="task.progress || 0" :stroke-width="14" style="flex: 1" />
          </div>
          <el-alert v-if="task.error_msg" type="error" :closable="false" :title="task.error_msg" />
        </el-card>
      </el-col>
      <el-col :span="10">
        <el-card shadow="never">
          <template #header>结果汇总</template>
          <el-row :gutter="10">
            <el-col :span="8" v-for="item in summaryItems" :key="item.label">
              <div class="sum-box">
                <div class="num">{{ item.value }}</div>
                <div class="label">{{ item.label }}</div>
              </div>
            </el-col>
          </el-row>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" class="mt">
      <template #header>扫描结果</template>
      <el-table :data="results" size="small">
        <el-table-column prop="target" label="目标" min-width="160" />
        <el-table-column prop="engine" label="引擎" width="120" />
        <el-table-column prop="engine_actual" label="实际引擎" width="130" />
        <el-table-column prop="result_type" label="类型" width="100" />
        <el-table-column label="主机在线" width="100">
          <template #default="{ row }">{{ parsed(row).host_up ? '在线' : '离线' }}</template>
        </el-table-column>
        <el-table-column label="开放服务" width="100">
          <template #default="{ row }">{{ (parsed(row).services || []).length }}</template>
        </el-table-column>
        <el-table-column label="发现项" width="100">
          <template #default="{ row }">{{ (parsed(row).findings || []).length }}</template>
        </el-table-column>
        <el-table-column prop="created_at" label="时间" width="160" />
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { getScan, getScanResults, startScan, stopScan } from '../../api/scan'
import { TASK_STATUS_MAP } from '../../utils/format'

const route = useRoute()
const id = route.params.id
const task = ref({})
const results = ref([])
const loading = ref(false)
let timer = null

const summaryItems = computed(() => {
  const s = task.value.result_summary || {}
  return [
    { label: '新增漏洞', value: s.vulnerabilities_created || 0 },
    { label: '更新漏洞', value: s.vulnerabilities_updated || 0 },
    { label: '发现服务', value: s.services_found || 0 }
  ]
})

function parsed(row) {
  try { return JSON.parse(row.normalized || '{}') } catch { return {} }
}

async function load() {
  loading.value = true
  try {
    task.value = await getScan(id)
    results.value = await getScanResults(id)
    if (['running', 'queued'].includes(task.value.status)) {
      timer = setTimeout(load, 3000)
    }
  } finally {
    loading.value = false
  }
}

async function start() {
  await startScan(id)
  ElMessage.success('扫描任务已启动')
  load()
}

async function stop() {
  await stopScan(id)
  ElMessage.success('已发送停止指令')
  load()
}

onMounted(load)
onBeforeUnmount(() => clearTimeout(timer))
</script>

<style scoped>
.title { font-weight: 600; font-size: 16px; }
.ml { margin-left: 8px; }
.mb { margin-bottom: 16px; }
.mt { margin-top: 16px; }
.progress-box { display: flex; align-items: center; gap: 12px; margin: 16px 0; }
.sum-box { text-align: center; padding: 16px 0; background: #f9fafb; border-radius: 8px; }
.sum-box .num { font-size: 26px; font-weight: 700; color: #409eff; }
.sum-box .label { color: #6b7280; font-size: 12px; margin-top: 4px; }
</style>
