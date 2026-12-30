import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, getToken, setToken, setUnauthorizedHandler } from './api'
import type { LoginResponse, Role, User } from './types'

interface AuthState {
  user: User | null
  loading: boolean
  /** Returns an MFA token when a second step is needed. */
  login: (username: string, password: string) => Promise<string | null>
  verifyMfa: (mfaToken: string, code: string) => Promise<void>
  logout: () => void
  refresh: () => Promise<void>
  can: (...roles: Role[]) => boolean
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  const logout = useCallback(() => {
    setToken(null)
    setUser(null)
  }, [])

  const refresh = useCallback(async () => {
    if (!getToken()) {
      setUser(null)
      return
    }
    try {
      setUser(await api.get<User>('/api/auth/me'))
    } catch {
      logout()
    }
  }, [logout])

  useEffect(() => {
    setUnauthorizedHandler(logout)
    refresh().finally(() => setLoading(false))
  }, [logout, refresh])

  const finish = (r: LoginResponse) => {
    if (!r.accessToken || !r.user) throw new Error('Unexpected login response')
    setToken(r.accessToken)
    setUser(r.user)
  }

  const value = useMemo<AuthState>(() => ({
    user,
    loading,
    async login(username, password) {
      const r = await api.post<LoginResponse>('/api/auth/login', { username, password })
      if (r.mfaRequired) return r.mfaToken
      finish(r)
      return null
    },
    async verifyMfa(mfaToken, code) {
      finish(await api.post<LoginResponse>('/api/auth/mfa/verify', { mfaToken, code }))
    },
    logout,
    refresh,
    can: (...roles) => !!user && roles.includes(user.role),
  }), [user, loading, logout, refresh])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth outside AuthProvider')
  return ctx
}
