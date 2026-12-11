import { createRouter, createWebHistory } from 'vue-router'
import { useUserStore } from '../stores/user'

const Layout = () => import('../components/Layout.vue')

const routes = [
  {
    path: '/login',
    name: 'login',
    component: () => import('../views/Login.vue'),
    meta: { public: true, title: '登录' }
  },
  {
    path: '/',
    component: Layout,
    redirect: '/dashboard',
    children: [
      {
        path: 'dashboard',
        name: 'dashboard',
        component: () => import('../views/Dashboard.vue'),
        meta: { title: '安全大屏', icon: 'DataLine', perm: 'dashboard:view' }
      },
      {
        path: 'assets',
        name: 'assets',
        component: () => import('../views/asset/AssetList.vue'),
        meta: { title: '资产管理', icon: 'Monitor', perm: 'asset:view' }
      },
      {
        path: 'scans',
        name: 'scans',
        component: () => import('../views/scan/ScanList.vue'),
        meta: { title: '漏洞扫描', icon: 'Aim', perm: 'scan:create' }
      },
      {
        path: 'scans/:id',
        name: 'scan-detail',
        component: () => import('../views/scan/ScanDetail.vue'),
        meta: { title: '扫描详情', hidden: true }
      },
      {
        path: 'vulnerabilities',
        name: 'vulnerabilities',
        component: () => import('../views/vulnerability/VulnList.vue'),
        meta: { title: '漏洞管理', icon: 'Warning', perm: 'vuln:view' }
      },
      {
        path: 'remedy',
        name: 'remedy',
        component: () => import('../views/remedy/RemedyList.vue'),
        meta: { title: '整改跟踪', icon: 'Finished', perm: 'vuln:verify' }
      },
      {
        path: 'risk-acceptance',
        name: 'risk-acceptance',
        component: () => import('../views/vulnerability/RiskAcceptance.vue'),
        meta: { title: '风险接受审批', icon: 'Stamp', perm: 'vuln:verify' }
      },
      {
        path: 'vulnerabilities/:id',
        name: 'vuln-detail',
        component: () => import('../views/vulnerability/VulnDetail.vue'),
        meta: { title: '漏洞详情', hidden: true }
      },
      {
        path: 'cve',
        name: 'cve',
        component: () => import('../views/cve/CveList.vue'),
        meta: { title: 'CVE 知识库', icon: 'DataAnalysis', perm: 'vuln:view', hidden: true }
      },
      {
        path: 'compliance',
        name: 'compliance',
        component: () => import('../views/compliance/ComplianceList.vue'),
        meta: { title: '等保测评', icon: 'DocumentChecked', perm: 'compliance:create' }
      },
      {
        path: 'compliance/:id',
        name: 'compliance-detail',
        component: () => import('../views/compliance/ComplianceDetail.vue'),
        meta: { title: '测评详情', hidden: true }
      },
      {
        path: 'ai',
        name: 'ai',
        component: () => import('../views/ai/AiChat.vue'),
        meta: { title: 'AI 安全助手', icon: 'ChatDotRound', perm: 'ai:chat' }
      },
      {
        path: 'ai-scan',
        name: 'ai-scan',
        component: () => import('../views/scan/AiScan.vue'),
        meta: { title: 'AI 智能扫描', icon: 'MagicStick', perm: 'scan:create' }
      },
      {
        path: 'reports',
        name: 'reports',
        component: () => import('../views/report/ReportList.vue'),
        meta: { title: '报告中心', icon: 'Document', perm: 'report:create' }
      },
      {
        path: 'system',
        name: 'system',
        component: () => import('../views/system/SystemManage.vue'),
        meta: { title: '系统管理', icon: 'Setting', perm: 'system:user' }
      }
    ]
  },
  {
    path: '/:pathMatch(.*)*',
    redirect: '/dashboard'
  }
]

const router = createRouter({
  history: createWebHistory(),
  routes
})

router.beforeEach((to, from, next) => {
  const store = useUserStore()
  if (to.meta.public) {
    if (store.isLoggedIn && to.name === 'login') return next('/dashboard')
    return next()
  }
  if (!store.isLoggedIn) {
    return next({ path: '/login', query: { redirect: to.fullPath } })
  }
  if (to.meta.perm && !store.hasPerm(to.meta.perm)) {
    return next('/dashboard')
  }
  document.title = to.meta.title ? `${to.meta.title} - SecAI` : 'SecAI'
  next()
})

export default router
