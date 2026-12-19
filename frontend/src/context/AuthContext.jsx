import { createContext, useContext, useEffect, useState, useCallback } from 'react'
import { supabase, isSupabaseConfigured } from '../lib/supabase'
import { api } from '../lib/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [session, setSession] = useState(null)
  const [user, setUser] = useState(null)
  const [profile, setProfile] = useState(null)
  const [preferences, setPreferences] = useState({})
  const [loading, setLoading] = useState(true)
  const [recoveryMode, setRecoveryMode] = useState(false)

  const refreshProfile = useCallback(async () => {
    if (!supabase) return null
    const { data } = await supabase.auth.getSession()
    if (!data?.session) {
      setProfile(null)
      setPreferences({})
      return null
    }
    try {
      const res = await api.get('/profile')
      setProfile(res.data?.profile || null)
      setPreferences(res.data?.preferences || {})
      return res.data?.profile || null
    } catch {
      return null
    }
  }, [])

  useEffect(() => {
    let active = true

    if (!isSupabaseConfigured || !supabase) {
      setLoading(false)
      return undefined
    }

    supabase.auth.getSession().then(async ({ data }) => {
      if (!active) return
      const currentSession = data?.session || null
      setSession(currentSession)
      setUser(currentSession?.user || null)
      if (currentSession?.user) {
        await refreshProfile()
      }
      if (active) setLoading(false)
    })

    const { data: subscription } = supabase.auth.onAuthStateChange(
      async (event, nextSession) => {
        if (!active) return
        setSession(nextSession)
        setUser(nextSession?.user || null)

        if (event === 'PASSWORD_RECOVERY') {
          setRecoveryMode(true)
        }
        if (event === 'SIGNED_OUT') {
          setProfile(null)
          setPreferences({})
          setRecoveryMode(false)
        } else if (
          (event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED' || event === 'USER_UPDATED') &&
          nextSession?.user
        ) {
          await refreshProfile()
        }
      }
    )

    return () => {
      active = false
      subscription?.subscription?.unsubscribe()
    }
  }, [refreshProfile])

  const requireClient = () => {
    if (!supabase) {
      throw new Error(
        'Supabase is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in frontend/.env.'
      )
    }
    return supabase
  }

  const signUp = async ({ email, password, fullName, username, redirectNext }) => {
    const client = requireClient()
    const cleanUsername = username.trim().toLowerCase()
    const callbackBase = `${window.location.origin}/auth/callback`
    const emailRedirectTo = redirectNext
      ? `${callbackBase}?next=${encodeURIComponent(redirectNext)}`
      : callbackBase

    const { data, error } = await client.auth.signUp({
      email: email.trim().toLowerCase(),
      password,
      options: {
        emailRedirectTo,
        data: {
          full_name: fullName.trim(),
          username: cleanUsername,
        },
      },
    })
    if (error) throw error
    return data
  }

  const signIn = async ({ email, password }) => {
    const client = requireClient()
    const { data, error } = await client.auth.signInWithPassword({
      email: email.trim().toLowerCase(),
      password,
    })
    if (error) throw error
    return data
  }

  const signOut = async () => {
    const client = requireClient()
    const { error } = await client.auth.signOut()
    if (error) throw error
    setSession(null)
    setUser(null)
    setProfile(null)
    setPreferences({})
  }

  const resetPasswordForEmail = async (email) => {
    const client = requireClient()
    const { error } = await client.auth.resetPasswordForEmail(email.trim().toLowerCase(), {
      redirectTo: `${window.location.origin}/reset-password`,
    })
    if (error) throw error
  }

  const updatePassword = async (newPassword) => {
    const client = requireClient()
    const { data, error } = await client.auth.updateUser({ password: newPassword })
    if (error) throw error
    setRecoveryMode(false)
    return data
  }

  const value = {
    supabaseConfigured: isSupabaseConfigured,
    session,
    user,
    profile,
    preferences,
    loading,
    recoveryMode,
    isAuthenticated: Boolean(user && session),
    accessToken: session?.access_token || null,
    signUp,
    signIn,
    signOut,
    resetPasswordForEmail,
    updatePassword,
    refreshProfile,
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider')
  }
  return ctx
}
