import axios from 'axios'
import { supabase } from './supabase'

export const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '')

// Centralized Axios client that attaches Supabase Bearer JWT automatically
export const api = axios.create({
  baseURL: API_URL,
})

api.interceptors.request.use(async (config) => {
  if (supabase) {
    try {
      const { data } = await supabase.auth.getSession()
      const token = data?.session?.access_token
      if (token) {
        config.headers = config.headers || {}
        config.headers.Authorization = `Bearer ${token}`
      }
    } catch {
      // Proceed without Authorization header if session lookup fails
    }
  }
  return config
})

export function extractApiError(err, fallback = 'Something went wrong. Please try again.') {
  const raw = err?.response?.data?.detail
  if (typeof raw === 'string' && raw.trim()) return raw
  if (raw && typeof raw === 'object' && raw.message) return String(raw.message)
  if (err?.message) return err.message
  return fallback
}
