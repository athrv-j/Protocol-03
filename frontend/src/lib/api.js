import axios from 'axios'

export const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '')

// Centralized Axios client for the RAKSHAK backend API (no auth/JWT required).
export const api = axios.create({
  baseURL: API_URL,
})

export function extractApiError(err, fallback = 'Something went wrong. Please try again.') {
  const raw = err?.response?.data?.detail
  if (typeof raw === 'string' && raw.trim()) return raw
  if (raw && typeof raw === 'object' && raw.message) return String(raw.message)
  if (err?.message) return err.message
  return fallback
}
