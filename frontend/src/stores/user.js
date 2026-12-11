import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { login as loginApi, getMe } from '../api/auth'

export const useUserStore = defineStore('user', () => {
  const token = ref(localStorage.getItem('secai_token') || '')
  const user = ref(JSON.parse(localStorage.getItem('secai_user') || 'null'))

  const permissions = computed(() => user.value?.permissions || [])
  const isLoggedIn = computed(() => !!token.value)

  function hasPerm(code) {
    if (!code) return true
    const perms = permissions.value
    return perms.includes('system:admin') || perms.includes(code)
  }

  async function login(form) {
    const data = await loginApi(form)
    token.value = data.token
    user.value = data.user
    localStorage.setItem('secai_token', data.token)
    localStorage.setItem('secai_user', JSON.stringify(data.user))
    return data
  }

  async function refresh() {
    if (!token.value) return
    try {
      const me = await getMe()
      user.value = me
      localStorage.setItem('secai_user', JSON.stringify(me))
    } catch (e) {
      logout()
    }
  }

  function logout() {
    token.value = ''
    user.value = null
    localStorage.removeItem('secai_token')
    localStorage.removeItem('secai_user')
  }

  return { token, user, permissions, isLoggedIn, hasPerm, login, refresh, logout }
})
