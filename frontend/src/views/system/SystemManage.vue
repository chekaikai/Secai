<template>
  <el-card shadow="never">
    <el-tabs v-model="tab">
      <el-tab-pane label="用户管理" name="users">
        <div class="toolbar">
          <div class="spacer"></div>
          <el-button type="primary" :icon="Plus" @click="openUser">新增用户</el-button>
        </div>
        <el-table :data="users" v-loading="loading" size="small" stripe>
          <el-table-column prop="id" label="ID" width="60" />
          <el-table-column prop="username" label="用户名" width="140" />
          <el-table-column prop="real_name" label="姓名" width="120" />
          <el-table-column prop="role_name" label="角色" width="120" />
          <el-table-column prop="email" label="邮箱" min-width="180" />
          <el-table-column prop="status" label="状态" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="row.status === 'active' ? 'success' : 'info'">{{ row.status }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="last_login" label="最近登录" width="170" />
          <el-table-column label="操作" width="170" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="editUser(row)">编辑</el-button>
              <el-button link type="warning" @click="resetPwd(row)">重置密码</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="角色权限" name="roles">
        <div class="toolbar">
          <div class="spacer"></div>
          <el-button type="primary" :icon="Plus" @click="openRole">新增角色</el-button>
        </div>
        <el-table :data="roles" size="small" stripe>
          <el-table-column prop="id" label="ID" width="60" />
          <el-table-column prop="name" label="角色名称" width="160" />
          <el-table-column prop="code" label="编码" width="140" />
          <el-table-column prop="description" label="说明" min-width="180" />
          <el-table-column label="权限" min-width="320">
            <template #default="{ row }">
              <el-tag v-for="c in row.permission_codes" :key="c" size="small" class="perm-tag">{{ c }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="AI 模型" name="ai">
        <el-alert type="info" :closable="false" class="mb"
                  title="留空或选择 rule_engine 将使用内置规则引擎；配置 OpenAI 兼容接口后可启用大模型。" />
        <div class="toolbar">
          <div class="spacer"></div>
          <el-button type="primary" :icon="Plus" @click="openModel">新增模型</el-button>
        </div>
        <el-table :data="models" size="small" stripe>
          <el-table-column prop="id" label="ID" width="60" />
          <el-table-column prop="name" label="名称" width="140" />
          <el-table-column prop="model_type" label="类型" width="150" />
          <el-table-column prop="model_name" label="模型标识" width="160" />
          <el-table-column prop="base_url" label="接口地址" min-width="180" show-overflow-tooltip />
          <el-table-column label="密钥" width="80">
            <template #default="{ row }">
              <el-tag v-if="row.model_type === 'rule_engine'" size="small" type="info">-</el-tag>
              <el-tag v-else-if="row.has_api_key" size="small" type="success">已配置</el-tag>
              <el-tag v-else size="small" type="danger">未配置</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="启用" width="80">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled" :disabled="row.model_type === 'rule_engine'"
                         @change="v => toggleModel(row, v)" />
            </template>
          </el-table-column>
          <el-table-column label="默认" width="80">
            <template #default="{ row }">
              <el-tag v-if="row.is_default" size="small" type="warning">默认</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="150" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="openModel(row)">编辑</el-button>
              <el-button v-if="row.model_type !== 'rule_engine'" link type="success"
                         :loading="testingId === row.id" @click="testModel(row)">测试</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="审计日志" name="audit">
        <div class="toolbar">
          <el-input v-model="auditQuery.keyword" placeholder="操作 / 对象" clearable style="width: 220px" />
          <el-select v-model="auditQuery.module" placeholder="模块" clearable style="width: 150px">
            <el-option v-for="m in ['auth', 'asset', 'scan', 'vuln', 'compliance', 'report', 'system']"
                       :key="m" :label="m" :value="m" />
          </el-select>
          <el-button type="primary" @click="loadAudit">查询</el-button>
        </div>
        <el-table :data="logs" size="small" stripe>
          <el-table-column prop="id" label="ID" width="70" />
          <el-table-column prop="username" label="操作人" width="120" />
          <el-table-column prop="module" label="模块" width="110" />
          <el-table-column prop="action" label="操作" width="140" />
          <el-table-column prop="target" label="对象" min-width="180" show-overflow-tooltip />
          <el-table-column prop="ip_address" label="IP" width="140" />
          <el-table-column prop="created_at" label="时间" width="170" />
        </el-table>
        <el-pagination
          class="pager"
          layout="total, prev, pager, next"
          :total="auditTotal"
          :page-size="auditQuery.page_size"
          :current-page="auditQuery.page"
          @current-change="p => { auditQuery.page = p; loadAudit() }"
        />
      </el-tab-pane>

      <el-tab-pane label="部门管理" name="depts">
        <div class="toolbar">
          <div class="spacer"></div>
          <el-button type="primary" :icon="Plus" @click="openDept">新增部门</el-button>
        </div>
        <el-table :data="depts" size="small" stripe>
          <el-table-column prop="id" label="ID" width="70" />
          <el-table-column prop="name" label="部门名称" width="220" />
          <el-table-column prop="description" label="说明" min-width="240" />
          <el-table-column label="操作" width="120">
            <template #default="{ row }">
              <el-button link type="danger" @click="removeDept(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="系统参数" name="configs">
        <el-alert type="info" :closable="false" class="mb"
                  title="平台运行参数（键值对），如扫描并发上限、会话超时等。" />
        <div class="toolbar">
          <div class="spacer"></div>
          <el-button type="primary" :icon="Plus" @click="openConfig">新增参数</el-button>
        </div>
        <el-table :data="configs" size="small" stripe>
          <el-table-column prop="config_key" label="参数名" width="220" />
          <el-table-column prop="config_value" label="值" min-width="200" show-overflow-tooltip />
          <el-table-column prop="description" label="说明" min-width="200" show-overflow-tooltip />
          <el-table-column label="操作" width="120">
            <template #default="{ row }">
              <el-button link type="danger" @click="removeConfig(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="插件管理" name="engines">
        <el-alert type="info" :closable="false" class="mb"
                  title="扫描引擎/插件列表。外部引擎（nmap/nuclei/trivy）需在部署环境安装后重新探测。" />
        <div class="toolbar">
          <el-button @click="doRefreshEngines" :loading="refreshLoading">重新探测外部引擎</el-button>
        </div>
        <el-table :data="engines" size="small" stripe>
          <el-table-column prop="id" label="ID" width="60" />
          <el-table-column prop="name" label="引擎" width="160" />
          <el-table-column prop="engine_type" label="类型" width="160" />
          <el-table-column label="检测状态" width="120">
            <template #default="{ row }">
              <el-tag size="small" :type="row.detected ? 'success' : 'warning'">
                {{ row.detected ? '已检测' : '未安装' }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="启用" width="90">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled" @change="v => toggleEngine(row, v)" />
            </template>
          </el-table-column>
          <el-table-column prop="version" label="版本" min-width="160" show-overflow-tooltip />
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="知识库" name="knowledge">
        <el-tabs v-model="kbTab">
          <el-tab-pane label="安全知识文档" name="docs">
            <div class="toolbar">
              <el-input v-model="kq.keyword" placeholder="搜索标题/内容" clearable style="width: 220px" @clear="loadKnowledge" />
              <el-button type="primary" @click="loadKnowledge">查询</el-button>
              <div class="spacer"></div>
              <el-button type="primary" :icon="Plus" @click="openDoc">新增文档</el-button>
            </div>
            <el-table :data="docs" size="small" stripe>
              <el-table-column prop="title" label="标题" min-width="220" show-overflow-tooltip />
              <el-table-column prop="category" label="分类" width="140" />
              <el-table-column prop="keywords" label="关键词" width="200" show-overflow-tooltip />
              <el-table-column prop="source" label="来源" width="110" />
              <el-table-column label="操作" width="140">
                <template #default="{ row }">
                  <el-button link type="primary" @click="openDoc(row)">编辑</el-button>
                  <el-button link type="danger" @click="removeDoc(row)">删除</el-button>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>
          <el-tab-pane label="CVE 漏洞库" name="cve">
            <CveList />
          </el-tab-pane>
        </el-tabs>
      </el-tab-pane>

      <el-tab-pane label="数据备份" name="backup">
        <el-alert type="info" :closable="false" class="mb"
                  title="导出核心业务数据为 JSON 备份；恢复仅写入空表，避免覆盖现有数据。建议定期备份并异地保存。" />
        <div class="toolbar">
          <el-button type="primary" @click="doBackup" :loading="backupLoading">导出备份</el-button>
          <el-button type="warning" @click="restoreVisible = true">从备份恢复</el-button>
        </div>
        <el-empty v-if="!backupInfo" description="尚未执行导出" :image-size="80" />
        <el-descriptions v-else :column="2" border>
          <el-descriptions-item label="导出时间">{{ backupInfo.exported_at }}</el-descriptions-item>
          <el-descriptions-item label="数据量">{{ backupSize }} 条</el-descriptions-item>
        </el-descriptions>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="userVisible" :title="userForm.id ? '编辑用户' : '新增用户'" width="500px">
      <el-form :model="userForm" label-width="80px">
        <el-form-item label="用户名">
          <el-input v-model="userForm.username" :disabled="!!userForm.id" />
        </el-form-item>
        <el-form-item v-if="!userForm.id" label="密码">
          <el-input v-model="userForm.password" type="password" show-password />
        </el-form-item>
        <el-form-item label="姓名"><el-input v-model="userForm.real_name" /></el-form-item>
        <el-form-item label="角色">
          <el-select v-model="userForm.role_id" style="width: 100%" clearable>
            <el-option v-for="r in roles" :key="r.id" :label="r.name" :value="r.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="邮箱"><el-input v-model="userForm.email" /></el-form-item>
        <el-form-item label="手机"><el-input v-model="userForm.phone" /></el-form-item>
        <el-form-item v-if="userForm.id" label="状态">
          <el-select v-model="userForm.status" style="width: 100%">
            <el-option label="启用" value="active" />
            <el-option label="停用" value="disabled" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="userVisible = false">取消</el-button>
        <el-button type="primary" @click="saveUser">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="roleVisible" title="新增角色" width="560px">
      <el-form :model="roleForm" label-width="80px">
        <el-form-item label="名称"><el-input v-model="roleForm.name" /></el-form-item>
        <el-form-item label="编码"><el-input v-model="roleForm.code" placeholder="如 operator" /></el-form-item>
        <el-form-item label="说明"><el-input v-model="roleForm.description" /></el-form-item>
        <el-form-item label="权限">
          <el-checkbox-group v-model="roleForm.permission_codes" class="perm-group">
            <el-checkbox v-for="p in permissionList" :key="p.code" :value="p.code" :label="p.code">
              {{ p.name }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="roleVisible = false">取消</el-button>
        <el-button type="primary" @click="saveRole">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="modelVisible" :title="modelForm.id ? '编辑模型' : '新增模型'" width="560px">
      <el-form :model="modelForm" label-width="90px">
        <el-form-item label="名称"><el-input v-model="modelForm.name" /></el-form-item>
        <el-form-item label="类型">
          <el-select v-model="modelForm.model_type" style="width: 100%">
            <el-option label="内置规则引擎" value="rule_engine" />
            <el-option label="OpenAI 兼容接口" value="openai_compatible" />
            <el-option label="Ollama 本地模型" value="ollama" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="modelForm.model_type !== 'rule_engine'" label="接口地址">
          <el-input v-model="modelForm.base_url" placeholder="如 https://api.deepseek.com/v1" />
        </el-form-item>
        <el-form-item v-if="modelForm.model_type === 'openai_compatible'" label="API Key">
          <el-input v-model="modelForm.api_key" type="password" show-password
                    :placeholder="modelForm.id && modelForm.has_api_key ? '已保存密钥（留空保持不变）' : 'sk-...'" />
          <div v-if="modelForm.id && modelForm.has_api_key" class="key-hint">
            密钥已保存且不会回显；留空提交则保持原密钥不变。
          </div>
        </el-form-item>
        <el-form-item v-if="modelForm.model_type !== 'rule_engine'" label="模型标识">
          <el-input v-model="modelForm.model_name" placeholder="如 deepseek-chat / gpt-4o-mini / qwen2.5" />
        </el-form-item>
        <el-form-item label="启用"><el-switch v-model="modelForm.enabled" /></el-form-item>
        <el-form-item label="设为默认">
          <el-switch v-model="modelForm.is_default" />
          <span class="key-hint" style="margin-left: 12px">
            设为默认后 AI 分析与问答优先使用该模型；调用失败自动降级为内置规则引擎。
          </span>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="modelVisible = false">取消</el-button>
        <el-button type="primary" @click="saveModel">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="deptVisible" title="新增部门" width="420px">
      <el-form :model="deptForm" label-width="70px">
        <el-form-item label="名称"><el-input v-model="deptForm.name" placeholder="如 安全运营部" /></el-form-item>
        <el-form-item label="说明"><el-input v-model="deptForm.description" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="deptVisible = false">取消</el-button>
        <el-button type="primary" @click="saveDept">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="configVisible" title="新增系统参数" width="480px">
      <el-form :model="configForm" label-width="70px">
        <el-form-item label="参数名"><el-input v-model="configForm.config_key" placeholder="如 scan.concurrent" /></el-form-item>
        <el-form-item label="值"><el-input v-model="configForm.config_value" /></el-form-item>
        <el-form-item label="说明"><el-input v-model="configForm.description" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="configVisible = false">取消</el-button>
        <el-button type="primary" @click="saveConfig">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="docVisible" :title="docForm.id ? '编辑文档' : '新增文档'" width="620px">
      <el-form :model="docForm" label-width="70px">
        <el-form-item label="标题"><el-input v-model="docForm.title" /></el-form-item>
        <el-form-item label="分类"><el-input v-model="docForm.category" placeholder="如 CVE 漏洞知识 / Linux 基线" /></el-form-item>
        <el-form-item label="关键词"><el-input v-model="docForm.keywords" placeholder="逗号分隔" /></el-form-item>
        <el-form-item label="内容"><el-input v-model="docForm.content" type="textarea" :rows="6" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="docVisible = false">取消</el-button>
        <el-button type="primary" @click="saveDoc">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="restoreVisible" title="从备份恢复" width="620px">
      <el-alert type="warning" :closable="false" class="mb"
                title="恢复仅写入空表，不会覆盖已有数据。请粘贴此前导出的备份 JSON。" />
      <el-input v-model="restoreJson" type="textarea" :rows="8" placeholder='{"app":"SecAI","data":{...}}' />
      <template #footer>
        <el-button @click="restoreVisible = false">取消</el-button>
        <el-button type="primary" @click="doRestore">恢复</el-button>
      </template>
    </el-dialog>
  </el-card>
</template>

<script setup>
import { ref, reactive, onMounted, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import CveList from '../cve/CveList.vue'
import {
  listUsers, createUser, updateUser, resetPassword,
  listRoles, createRole, listPermissions,
  listAuditLogs, listAiModels as listSysAiModels, createAiModel, updateAiModel,
  toggleAiModel, testAiModel,
  listDepartments, createDepartment, deleteDepartment,
  listConfigs, upsertConfig, deleteConfig,
  listEngines, toggleEngine as toggleEngineApi, refreshEngines,
  listKnowledge, createKnowledge, updateKnowledge, deleteKnowledge,
  backupData, restoreData
} from '../../api/system'

const tab = ref('users')
const loading = ref(false)

const users = ref([])
const roles = ref([])
const permissionList = ref([])
const models = ref([])
const logs = ref([])
const auditTotal = ref(0)
const auditQuery = reactive({ page: 1, page_size: 20, keyword: '', module: '' })

const userVisible = ref(false)
const userForm = reactive({ id: null, username: '', password: '', real_name: '', email: '', phone: '', role_id: null, status: 'active' })
const roleVisible = ref(false)
const roleForm = reactive({ name: '', code: '', description: '', permission_codes: [] })
const modelVisible = ref(false)
const modelForm = reactive({ id: null, name: '', model_type: 'rule_engine', base_url: '', api_key: '', model_name: '', enabled: true, is_default: false })

// P2：部门
const depts = ref([])
const deptVisible = ref(false)
const deptForm = reactive({ name: '', description: '' })

// P2：系统参数
const configs = ref([])
const configVisible = ref(false)
const configForm = reactive({ config_key: '', config_value: '', description: '' })

// P2：插件/引擎
const engines = ref([])
const refreshLoading = ref(false)

// P2：知识库
const docs = ref([])
const kq = reactive({ keyword: '' })
const kbTab = ref('docs')
const docVisible = ref(false)
const docForm = reactive({ id: null, title: '', category: '', keywords: '', content: '' })

// P2：备份
const backupLoading = ref(false)
const backupInfo = ref(null)
const backupSize = ref(0)
const restoreVisible = ref(false)
const restoreJson = ref('')

async function loadDepts() { depts.value = await listDepartments() }
function openDept() { Object.assign(deptForm, { name: '', description: '' }); deptVisible.value = true }
async function saveDept() {
  if (!deptForm.name.trim()) return ElMessage.warning('请输入部门名称')
  await createDepartment(deptForm)
  ElMessage.success('已保存'); deptVisible.value = false; loadDepts()
}
async function removeDept(row) {
  await ElMessageBox.confirm(`确认删除部门「${row.name}」？`, '提示', { type: 'warning' })
  await deleteDepartment(row.id); ElMessage.success('已删除'); loadDepts()
}

async function loadConfigs() { configs.value = await listConfigs() }
function openConfig() { Object.assign(configForm, { config_key: '', config_value: '', description: '' }); configVisible.value = true }
async function saveConfig() {
  if (!configForm.config_key.trim()) return ElMessage.warning('请输入参数名')
  await upsertConfig(configForm)
  ElMessage.success('已保存'); configVisible.value = false; loadConfigs()
}
async function removeConfig(row) {
  await ElMessageBox.confirm(`确认删除参数「${row.config_key}」？`, '提示', { type: 'warning' })
  await deleteConfig(row.id); ElMessage.success('已删除'); loadConfigs()
}

async function loadEngines() { engines.value = await listEngines() }
async function doRefreshEngines() {
  refreshLoading.value = true
  try { engines.value = await refreshEngines(); ElMessage.success('已重新探测外部引擎') }
  finally { refreshLoading.value = false }
}
async function toggleEngine(row, enabled) {
  try { await toggleEngineApi(row.id, enabled); ElMessage.success('已更新') } catch (e) {}
  loadEngines()
}

async function loadKnowledge() { docs.value = (await listKnowledge(kq)).items }
function openDoc(row) {
  if (row) Object.assign(docForm, row)
  else Object.assign(docForm, { id: null, title: '', category: '', keywords: '', content: '' })
  docVisible.value = true
}
async function saveDoc() {
  if (!docForm.title.trim()) return ElMessage.warning('请输入标题')
  if (docForm.id) await updateKnowledge(docForm.id, docForm)
  else await createKnowledge(docForm)
  ElMessage.success('已保存'); docVisible.value = false; loadKnowledge()
}
async function removeDoc(row) {
  await ElMessageBox.confirm(`确认删除文档「${row.title}」？`, '提示', { type: 'warning' })
  await deleteKnowledge(row.id); ElMessage.success('已删除'); loadKnowledge()
}

async function doBackup() {
  backupLoading.value = true
  try {
    const data = await backupData()
    backupInfo.value = data
    backupSize.value = Object.values(data.data || {}).reduce((s, arr) => s + (arr?.length || 0), 0)
    // 触发浏览器下载
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `secai-backup-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success('备份已导出')
  } finally { backupLoading.value = false }
}
async function doRestore() {
  let payload
  try { payload = JSON.parse(restoreJson.value) }
  catch (e) { return ElMessage.error('JSON 格式错误') }
  const res = await restoreData(payload)
  ElMessage.success(res.message || '恢复完成')
  restoreVisible.value = false
  restoreJson.value = ''
}

async function loadUsers() {
  loading.value = true
  try {
    users.value = (await listUsers({ page: 1, page_size: 100 })).items
  } finally { loading.value = false }
}

async function loadRoles() {
  roles.value = await listRoles()
}

async function loadModels() {
  models.value = await listSysAiModels()
}

async function loadAudit() {
  const data = await listAuditLogs(auditQuery)
  logs.value = data.items
  auditTotal.value = data.total
}

function openUser() {
  Object.assign(userForm, { id: null, username: '', password: '', real_name: '', email: '', phone: '', role_id: null, status: 'active' })
  userVisible.value = true
}

function editUser(row) {
  Object.assign(userForm, row, { password: '' })
  userVisible.value = true
}

async function saveUser() {
  if (userForm.id) {
    await updateUser(userForm.id, {
      real_name: userForm.real_name, email: userForm.email, phone: userForm.phone,
      role_id: userForm.role_id, status: userForm.status
    })
  } else {
    await createUser({
      username: userForm.username, password: userForm.password, real_name: userForm.real_name,
      email: userForm.email, phone: userForm.phone, role_id: userForm.role_id
    })
  }
  ElMessage.success('已保存')
  userVisible.value = false
  loadUsers()
}

async function resetPwd(row) {
  await ElMessageBox.confirm(`确认重置用户「${row.username}」的密码？`, '提示', { type: 'warning' })
  const res = await resetPassword(row.id)
  ElMessage.success(res.message || '密码已重置')
}

async function openRole() {
  Object.assign(roleForm, { name: '', code: '', description: '', permission_codes: [] })
  if (!permissionList.value.length) permissionList.value = await listPermissions()
  roleVisible.value = true
}

async function saveRole() {
  await createRole(roleForm)
  ElMessage.success('角色已创建')
  roleVisible.value = false
  loadRoles()
}

function openModel(row) {
  if (row) {
    Object.assign(modelForm, row, { api_key: '', has_api_key: !!row.has_api_key })
  } else {
    Object.assign(modelForm, { id: null, name: '', model_type: 'rule_engine', base_url: '', api_key: '', model_name: '', enabled: true, is_default: false, has_api_key: false })
  }
  modelVisible.value = true
}

async function saveModel() {
  const payload = { ...modelForm }
  delete payload.has_api_key
  if (modelForm.id) {
    // 编辑：API Key 留空 = 保持不变（后端语义：null 不修改，空串清除）
    if (payload.api_key === '') delete payload.api_key
    await updateAiModel(modelForm.id, payload)
  } else {
    if (payload.api_key === '') delete payload.api_key
    await createAiModel(payload)
  }
  ElMessage.success('已保存')
  modelVisible.value = false
  loadModels()
}

const testingId = ref(null)

async function toggleModel(row, enabled) {
  try {
    await toggleAiModel(row.id, enabled)
    ElMessage.success(enabled ? `模型「${row.name}」已启用` : `模型「${row.name}」已停用`)
  } catch (e) {
    // 规则引擎等不允许停用的情况由后端拦截
  }
  loadModels()
}

async function testModel(row) {
  testingId.value = row.id
  try {
    const res = await testAiModel(row.id)
    if (res.success) ElMessage.success(res.message)
    else ElMessage.error(res.message)
  } finally {
    testingId.value = null
  }
}

watch(tab, t => {
  if (t === 'users') { loadUsers(); if (!roles.value.length) loadRoles() }
  if (t === 'roles') { loadRoles(); if (!permissionList.value.length) listPermissions().then(d => (permissionList.value = d)) }
  if (t === 'ai') loadModels()
  if (t === 'audit') loadAudit()
  if (t === 'depts') loadDepts()
  if (t === 'configs') loadConfigs()
  if (t === 'engines') loadEngines()
  if (t === 'knowledge') loadKnowledge()
})

onMounted(() => {
  loadUsers()
  loadRoles()
})
</script>

<style scoped>
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; }
.spacer { flex: 1; }
.pager { margin-top: 14px; justify-content: flex-end; }
.perm-tag { margin: 2px 4px 2px 0; }
.perm-group { display: flex; flex-direction: column; max-height: 260px; overflow: auto; }
.mb { margin-bottom: 12px; }
.key-hint { font-size: 12px; color: #909399; line-height: 1.6; margin-top: 4px; }
</style>
