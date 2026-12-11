<template>
  <div class="login-page">
    <div class="login-card">
      <div class="brand">
        <el-icon :size="34" color="#409eff"><Lock /></el-icon>
        <h1>SecAI 智能漏洞扫描与等保测评平台</h1>
        <p>安全资产 · 漏洞闭环 · 等保合规 · AI 赋能</p>
      </div>
      <el-form ref="formRef" :model="form" :rules="rules" size="large" @keyup.enter="submit">
        <el-form-item prop="username">
          <el-input v-model="form.username" placeholder="用户名" :prefix-icon="User" />
        </el-form-item>
        <el-form-item prop="password">
          <el-input
            v-model="form.password"
            type="password"
            show-password
            placeholder="密码"
            :prefix-icon="Key"
          />
        </el-form-item>
        <el-button type="primary" class="submit" :loading="loading" @click="submit">
          登 录
        </el-button>
      </el-form>
      <p class="tip">默认账号 admin / admin123</p>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { User, Key } from '@element-plus/icons-vue'
import { useUserStore } from '../stores/user'

const router = useRouter()
const route = useRoute()
const userStore = useUserStore()

const formRef = ref()
const loading = ref(false)
const form = reactive({ username: 'admin', password: 'admin123' })
const rules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [{ required: true, message: '请输入密码', trigger: 'blur' }]
}

async function submit() {
  await formRef.value.validate()
  loading.value = true
  try {
    await userStore.login(form)
    ElMessage.success('登录成功')
    router.push(route.query.redirect || '/dashboard')
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-page {
  height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: radial-gradient(circle at 20% 20%, #1e3a8a 0%, #0f172a 45%, #020617 100%);
}
.login-card {
  width: 420px;
  padding: 40px 36px 28px;
  border-radius: 14px;
  background: rgba(17, 24, 39, 0.92);
  border: 1px solid #1f2937;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
}
.brand { text-align: center; color: #e5e7eb; margin-bottom: 26px; }
.brand h1 { font-size: 19px; margin: 12px 0 6px; }
.brand p { font-size: 12px; color: #9ca3af; }
.submit { width: 100%; margin-top: 6px; }
.tip { text-align: center; color: #6b7280; font-size: 12px; margin-top: 18px; }
</style>
