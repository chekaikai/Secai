<template>
  <div>
    <el-card shadow="never">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="项目名称" clearable style="width: 200px" @keyup.enter="load" />
        <el-select v-model="query.category" placeholder="测评分类" clearable style="width: 150px" @change="load">
          <el-option v-for="c in PROJECT_CATEGORIES" :key="c" :label="c" :value="c" />
        </el-select>
        <el-button type="primary" @click="load">查询</el-button>
        <div class="spacer"></div>
        <el-button type="primary" :icon="Plus" @click="openCreate">新建测评项目</el-button>
      </div>

      <el-table :data="items" v-loading="loading" stripe>
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="name" label="项目名称" min-width="180" show-overflow-tooltip />
        <el-table-column prop="category" label="分类" width="130" />
        <el-table-column prop="standard" label="标准" width="160" />
        <el-table-column prop="level" label="等级" width="70" />
        <el-table-column prop="status" label="状态" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === '已完成' ? 'success' : 'primary'">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="整体得分" width="120">
          <template #default="{ row }">
            <span class="score">{{ row.overall_score }}</span>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="160">
          <template #default="{ row }">
            <el-progress :percentage="Number(row.progress) || 0" :stroke-width="10" />
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="160" />
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="$router.push(`/compliance/${row.id}`)">进入测评</el-button>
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

    <el-dialog v-model="createVisible" title="新建等保测评项目" width="560px">
      <el-form ref="formRef" :model="form" label-width="100px">
        <el-form-item label="项目名称" prop="name" :rules="[{ required: true, message: '请输入项目名称' }]">
          <el-input v-model="form.name" />
        </el-form-item>
        <el-form-item label="测评标准">
          <el-input v-model="form.standard" />
        </el-form-item>
        <el-form-item label="等级">
          <el-select v-model="form.level" style="width: 100%" @change="pickTemplate">
            <el-option v-for="lv in LEVELS" :key="lv" :label="lv" :value="lv" />
          </el-select>
        </el-form-item>
        <el-form-item label="测评分类">
          <el-select v-model="form.category" style="width: 100%" @change="pickTemplate">
            <el-option v-for="c in PROJECT_CATEGORIES" :key="c" :label="c" :value="c" />
          </el-select>
        </el-form-item>
        <el-form-item label="检查模板">
          <el-select v-model="form.template_id" style="width: 100%" placeholder="选择模板">
            <el-option v-for="t in levelTemplates" :key="t.id"
                       :label="t.name.includes(t.level) ? t.name : `${t.name}（${t.level}）`" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="测评对象">
          <el-select v-model="form.asset_ids" multiple filterable style="width: 100%">
            <el-option v-for="a in assets" :key="a.id" :label="a.name" :value="a.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" type="textarea" :rows="3" />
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
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { listProjects, createProject, deleteProject, listTemplates } from '../../api/compliance'
import { listAssets } from '../../api/asset'

const items = ref([])
const total = ref(0)
const loading = ref(false)
const query = reactive({ page: 1, page_size: 20, keyword: '', category: '' })
const createVisible = ref(false)
const formRef = ref()
const templates = ref([])
const assets = ref([])
const PROJECT_CATEGORIES = [
  '综合测评', '安全技术测评', '安全管理测评', 'Linux 服务器测评', 'Windows 服务器测评'
]
const LEVELS = ['一级', '二级', '三级', '四级', '五级']
const levelTemplates = computed(() => templates.value.filter(t => t.level === form.level))
const form = reactive({
  name: '', standard: 'GB/T 22239-2019', level: '三级', category: '综合测评',
  template_id: null, asset_ids: [], description: ''
})

// 只展示当前等级可用的模板，并优先匹配测评分类
function pickTemplate() {
  const exact = levelTemplates.value.find(t => t.category === form.category)
  const general = levelTemplates.value.find(t => t.category === '全部')
  const target = exact || general || levelTemplates.value[0]
  form.template_id = target ? target.id : null
}

async function load() {
  loading.value = true
  try {
    const data = await listProjects(query)
    items.value = data.items
    total.value = data.total
  } finally {
    loading.value = false
  }
}

async function openCreate() {
  createVisible.value = true
  if (!templates.value.length) {
    templates.value = await listTemplates()
    assets.value = (await listAssets({ page: 1, page_size: 200 })).items
  }
  pickTemplate()
}

async function create() {
  await formRef.value.validate()
  await createProject(form)
  ElMessage.success('测评项目已创建')
  createVisible.value = false
  load()
}

async function remove(row) {
  await ElMessageBox.confirm(
    `确认删除测评项目「${row.name}」？其检查项、测评结果与证据记录将一并删除，且不可恢复。`,
    '删除确认', { type: 'warning' })
  try {
    await deleteProject(row.id)
    ElMessage.success('测评项目已删除')
    load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '删除失败')
  }
}

onMounted(load)
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; margin-bottom: 14px; align-items: center; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.score { font-weight: 700; color: #409eff; }
</style>
