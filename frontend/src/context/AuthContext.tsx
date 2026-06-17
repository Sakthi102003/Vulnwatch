import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import { jwtDecode } from 'jwt-decode'

import { api, setAuthToken } from '@/api/client'
import type { AuthResponse, LoginPayload, RegisterPayload, UserPublic } from '@/lib/types'

interface AuthContextValue {
  user: UserPublic | null
  token: string | null
  isAuthenticated: boolean
  loading: boolean
  login: (payload: LoginPayload) => Promise<void>
  register: (payload: RegisterPayload) => Promise<void>
  logout: () => void
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)
const STORAGE_KEY = 'vulnwatch-auth'

function loadStoredAuth() {
  const raw = localStorage.getItem(STORAGE_KEY)
  if (!raw) {
    return { token: null, user: null as UserPublic | null }
  }

  try {
    return JSON.parse(raw) as { token: string; user: UserPublic }
  } catch {
    return { token: null, user: null }
  }
}

function persistAuth(token: string, user: UserPublic) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ token, user }))
  setAuthToken(token)
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const initialAuth = loadStoredAuth()
  const [token, setToken] = useState<string | null>(initialAuth.token)
  const [user, setUser] = useState<UserPublic | null>(initialAuth.user)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (initialAuth.token) {
      setAuthToken(initialAuth.token)
    }
    setLoading(false)
  }, [])

  async function completeAuth(response: AuthResponse) {
    const decoded = jwtDecode<{ sub: string; email: string; exp: number }>(response.access_token)
    const normalizedUser = {
      id: response.user.id || decoded.sub,
      email: response.user.email || decoded.email,
      created_at: response.user.created_at,
    }

    setToken(response.access_token)
    setUser(normalizedUser)
    persistAuth(response.access_token, normalizedUser)
  }

  async function login(payload: LoginPayload) {
    const { data } = await api.post<AuthResponse>('/auth/login', payload)
    await completeAuth(data)
  }

  async function register(payload: RegisterPayload) {
    const { data } = await api.post<AuthResponse>('/auth/register', payload)
    await completeAuth(data)
  }

  function logout() {
    localStorage.removeItem(STORAGE_KEY)
    setAuthToken(null)
    setToken(null)
    setUser(null)
  }

  const value = useMemo(
    () => ({
      user,
      token,
      isAuthenticated: Boolean(token),
      loading,
      login,
      register,
      logout,
    }),
    [user, token, loading],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider')
  }
  return context
}
