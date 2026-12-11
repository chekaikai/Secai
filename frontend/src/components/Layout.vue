<template>
  <div class="secai-layout">
    <!-- 左侧导航 -->
    <aside class="sidebar">
      <div class="logo" @click="router.push('/dashboard')">
        <div class="logo-icon"><el-icon><Lock /></el-icon></div>
        <div class="logo-text">
          <strong>SecAI</strong>
          <span>智能安全评估平台</span>
        </div>
      </div>

      <nav class="nav-menu">
        <div
          v-for="item in menus"
          :key="item.path"
          class="nav-item"
          :class="{ active: activeMenu === `/${item.path}` }"
          @click="router.push(`/${item.path}`)"
        >
          <el-icon><component :is="item.meta.icon" /></el-icon>
          <span>{{ item.meta.title }}</span>
          <span v-if="item.path === 'risk-acceptance' && pendingApprovals" class="nav-badge">
            {{ pendingApprovals }}
          </span>
        </div>
      </nav>

      <div class="sidebar-bottom">
        <div class="earth-glow"></div>
        <p>守护数字世界</p>
        <p>从 SecAI 开始</p>
        <div class="version">SecAI v1.0.0<br />© 2026 SecAI</div>
      </div>
    </aside>

    <!-- 主区域 -->
    <main class="main-container">
      <header class="topbar">
        <div class="page-title">
          <span class="title-decoration">▰▰</span>
          <strong>{{ currentTitle }}</strong>
          <span class="english-title">Security Intelligence Platform</span>
        </div>

        <div class="topbar-right">
          <el-input v-model="searchText" placeholder="搜索资产、漏洞、任务..." class="search-input">
            <template #prefix><el-icon><Search /></el-icon></template>
            <template #suffix><span class="shortcut">⌘K</span></template>
          </el-input>

          <div class="top-icon">
            <el-badge :value="alertCount" :hidden="!alertCount">
              <el-icon><Bell /></el-icon>
            </el-badge>
          </div>

          <el-dropdown @command="onCommand">
            <div class="user-info">
              <el-avatar :size="32" class="avatar">{{ avatarText }}</el-avatar>
              <span>{{ userStore.user?.real_name || userStore.user?.username || '用户' }}</span>
              <el-icon><ArrowDown /></el-icon>
            </div>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item disabled>
                  {{ userStore.user?.role || '未分配角色' }}
                </el-dropdown-item>
                <el-dropdown-item divided command="logout">退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <div class="page-body" :class="{ 'is-dashboard': isDashboard }">
        <router-view />
      </div>
    </main>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Lock, Search, Bell, ArrowDown } from '@element-plus/icons-vue'
import { useUserStore } from '../stores/user'
import { listRiskAcceptance } from '../api/vulnerability'

const route = useRoute()
const router = useRouter()
const userStore = useUserStore()

const searchText = ref('')
const pendingApprovals = ref(0)
let pendingTimer = null

async function loadPendingApprovals() {
  try {
    const rows = await listRiskAcceptance({ status: 'pending' })
    pendingApprovals.value = Array.isArray(rows) ? rows.length : 0
  } catch (e) {
    pendingApprovals.value = 0
  }
}

function onRiskAcceptanceChanged() {
  loadPendingApprovals()
}

onMounted(() => {
  loadPendingApprovals()
  pendingTimer = setInterval(loadPendingApprovals, 60000)
  window.addEventListener('risk-acceptance-changed', onRiskAcceptanceChanged)
})

onUnmounted(() => {
  if (pendingTimer) clearInterval(pendingTimer)
  window.removeEventListener('risk-acceptance-changed', onRiskAcceptanceChanged)
})

watch(() => route.path, loadPendingApprovals)

const menus = computed(() => {
  const children = router.options.routes.find(r => r.path === '/')?.children || []
  return children.filter(c => !c.meta?.hidden && userStore.hasPerm(c.meta?.perm))
})

const activeMenu = computed(() => {
  if (route.path.startsWith('/scans')) return '/scans'
  if (route.path.startsWith('/vulnerabilities')) return '/vulnerabilities'
  if (route.path.startsWith('/compliance')) return '/compliance'
  return route.path
})

const currentTitle = computed(() => route.meta?.title || 'SecAI')
const isDashboard = computed(() => route.path.startsWith('/dashboard'))

const avatarText = computed(() => {
  const name = userStore.user?.real_name || userStore.user?.username || 'U'
  return name.slice(0, 1).toUpperCase()
})

const alertCount = computed(() => 0)

function onCommand(cmd) {
  if (cmd === 'logout') {
    userStore.logout()
    router.push('/login')
  }
}
</script>

<style scoped>
* { box-sizing: border-box; }

.secai-layout {
  --panel: rgba(7, 25, 49, .94);
  display: flex;
  width: 100%;
  min-height: 100vh;
  overflow: hidden;
  color: #e6f3ff;
  background:
    radial-gradient(ellipse at 50% 45%, rgba(0, 92, 190, .15), transparent 42%),
    linear-gradient(135deg, #020a18, #06172e 55%, #020a18);
  font-family: "Microsoft YaHei", "PingFang SC", Arial, sans-serif;
}

/* ---------- 侧边栏 ---------- */
.sidebar {
  width: 202px;
  min-width: 202px;
  min-height: 100vh;
  position: relative;
  display: flex;
  flex-direction: column;
  background: linear-gradient(180deg, #06172e, #041126 65%, #020c1d);
  border-right: 1px solid rgba(32, 144, 255, .35);
  z-index: 5;
}

.logo {
  height: 73px;
  display: flex;
  align-items: center;
  padding: 0 22px;
  gap: 12px;
  border-bottom: 1px solid rgba(40, 130, 220, .25);
  cursor: pointer;
}

.logo-icon {
  width: 40px;
  height: 40px;
  display: grid;
  place-items: center;
  border-radius: 12px;
  color: #fff;
  font-size: 27px;
  background: linear-gradient(145deg, #238cff, #1242a8);
  box-shadow: 0 0 20px rgba(0, 137, 255, .5);
}

.logo-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.logo-text strong {
  font-size: 22px;
  letter-spacing: 1px;
}

.logo-text span {
  font-size: 10px;
  color: #81b8ed;
  letter-spacing: 1px;
}

.nav-menu {
  padding: 24px 12px;
}

.nav-item {
  height: 45px;
  margin-bottom: 8px;
  padding: 0 15px;
  display: flex;
  align-items: center;
  gap: 13px;
  cursor: pointer;
  color: #9eb9d9;
  border: 1px solid transparent;
  border-radius: 7px;
  transition: .25s;
  font-size: 14px;
}

.nav-item:hover {
  color: #fff;
  background: rgba(19, 115, 220, .15);
}

.nav-item.active {
  color: #fff;
  background: linear-gradient(90deg, rgba(0, 139, 255, .42), rgba(0, 87, 196, .12));
  border: 1px solid #28aaff;
  box-shadow: 0 0 12px rgba(0, 151, 255, .4), inset 0 0 15px rgba(0, 132, 255, .17);
}

.nav-item .el-icon { font-size: 19px; }

.nav-badge {
  margin-left: auto;
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  border-radius: 9px;
  background: #f5222d;
  color: #fff;
  font-size: 11px;
  font-weight: 600;
  line-height: 18px;
  text-align: center;
  box-shadow: 0 0 6px rgba(245, 34, 45, .65);
}

.sidebar-bottom {
  position: relative;
  flex: 1;
  min-height: 180px;
  padding: 20px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  color: #9dd9ff;
  background: radial-gradient(ellipse at bottom, rgba(0, 109, 255, .25), transparent 65%);
}

.earth-glow {
  position: absolute;
  width: 250px;
  height: 150px;
  left: -45px;
  bottom: 65px;
  border-radius: 50%;
  background: radial-gradient(ellipse, rgba(0, 139, 255, .4), transparent 70%);
  filter: blur(12px);
}

.sidebar-bottom p {
  z-index: 1;
  margin: 3px 0;
  font-size: 14px;
  font-weight: bold;
}

.version {
  margin-top: 40px;
  color: #6588ac;
  font-size: 11px;
  line-height: 22px;
}

/* ---------- 主区域 ---------- */
.main-container {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
}

.topbar {
  height: 73px;
  padding: 0 25px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: rgba(3, 15, 32, .92);
  border-bottom: 1px solid rgba(32, 144, 255, .28);
  flex-shrink: 0;
}

.page-title {
  display: flex;
  align-items: center;
  gap: 12px;
  white-space: nowrap;
}

.page-title strong {
  font-size: 24px;
  letter-spacing: 2px;
}

.title-decoration {
  color: #1caaff;
  font-size: 17px;
  letter-spacing: -5px;
  margin-right: 5px;
}

.english-title {
  color: #7399c2;
  font-size: 12px;
}

.topbar-right {
  display: flex;
  align-items: center;
  gap: 27px;
}

.search-input { width: 305px; }

.search-input :deep(.el-input__wrapper) {
  background: #06172e;
  box-shadow: 0 0 0 1px rgba(56, 143, 220, .5) inset;
  border-radius: 8px;
}

.search-input :deep(.el-input__inner) { color: #e4f3ff; }
.search-input :deep(.el-input__inner::placeholder) { color: #718cae; }
.search-input :deep(.el-input__prefix-inner) { color: #80bfff; }

.shortcut {
  color: #7899bd;
  font-size: 11px;
}

.top-icon {
  color: #b8d9ff;
  font-size: 21px;
  cursor: pointer;
  display: flex;
}

.user-info {
  display: flex;
  align-items: center;
  gap: 9px;
  color: #c8ddf4;
  font-size: 13px;
  cursor: pointer;
  outline: none;
}

.avatar {
  background: linear-gradient(135deg, #278cff, #1251ba);
  border: 1px solid #49baff;
}

/* ---------- 页面内容 ---------- */
.page-body {
  flex: 1;
  min-height: 0;
  padding: 17px 20px 14px;
  overflow-y: auto;
}

.page-body.is-dashboard {
  padding: 17px 20px 10px;
  overflow-y: auto;
}

/* ---------- Element Plus 深色适配 ---------- */
.page-body :deep(.el-card) {
  background: linear-gradient(145deg, rgba(8, 30, 57, .97), rgba(4, 17, 36, .97));
  border: 1px solid rgba(35, 139, 240, .35);
  border-radius: 12px;
  color: #e6f3ff;
  box-shadow: inset 0 0 20px rgba(0, 100, 210, .07), 0 0 13px rgba(0, 91, 180, .08);
}

.page-body :deep(.el-card__header) {
  border-bottom: 1px solid rgba(49, 120, 184, .25);
  color: #e1f0ff;
}

.page-body :deep(.el-dialog) {
  background: #071a35;
  border: 1px solid rgba(35, 139, 240, .45);
  color: #e6f3ff;
}

.page-body :deep(.el-dialog__title) { color: #e6f3ff; }

.page-body :deep(.el-dialog__body) { color: #d8e9fb; }

.page-body :deep(.el-table) {
  background: transparent;
  --el-table-border-color: rgba(53, 114, 170, .18);
  --el-table-header-bg-color: rgba(13, 48, 83, .75);
  --el-table-tr-bg-color: transparent;
  --el-table-row-hover-bg-color: rgba(20, 116, 202, .15);
  --el-table-bg-color: transparent;
  --el-table-text-color: #c8dcef;
  --el-table-header-text-color: #8fb7dc;
}

.page-body :deep(.el-table__inner-wrapper::before) { display: none; }

.page-body :deep(.el-table) .el-table__body tr { background: transparent; }

.page-body :deep(.el-table) .el-table__body tr:hover > td {
  background: rgba(20, 116, 202, .15) !important;
}

.page-body :deep(.el-table) .el-table__body tr.el-table__row--striped td.el-table__cell {
  background: rgba(13, 44, 78, .45);
}

.page-body :deep(.el-pagination) {
  --el-pagination-text-color: #9db9d7;
  --el-pagination-button-disabled-bg-color: transparent;
}

.page-body :deep(.el-pagination .el-pager li),
.page-body :deep(.el-pagination button) {
  background: rgba(11, 35, 66, .8);
  color: #9db9d7;
}

.page-body :deep(.el-pagination .el-pager li.is-active) {
  background: rgba(0, 131, 255, .4);
  color: #fff;
}

.page-body :deep(.el-tabs__item) {
  color: #8fb7dc;
}

.page-body :deep(.el-tabs__item.is-active),
.page-body :deep(.el-tabs__item:hover) {
  color: #4db5ff;
}

.page-body :deep(.el-tabs__nav-wrap::after) {
  background-color: rgba(49, 120, 184, .25);
}

.page-body :deep(.el-tabs__active-bar) {
  background-color: #26baff;
}

.page-body :deep(.el-loading-mask) {
  background: rgba(4, 17, 36, .7);
}

/* 响应式 */
@media (max-width: 1250px) {
  .sidebar { width: 170px; min-width: 170px; }
}

@media (max-width: 850px) {
  .sidebar { width: 64px; min-width: 64px; }

  .logo { justify-content: center; padding: 0; }

  .logo-text,
  .nav-item span,
  .sidebar-bottom { display: none; }

  .nav-menu { padding: 20px 8px; }

  .nav-item { justify-content: center; padding: 0; }

  .page-title strong { font-size: 16px; }
  .english-title { display: none; }
  .topbar-right { gap: 12px; }
  .search-input { width: 180px; }
}

@media (max-width: 550px) {
  .topbar { padding: 0 12px; }
  .search-input { display: none; }
  .user-info span, .user-info .el-icon { display: none; }
  .page-body { padding: 12px; }
}
</style>
