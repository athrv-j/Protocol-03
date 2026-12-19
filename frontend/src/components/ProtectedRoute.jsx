import { Navigate, useLocation } from 'react-router-dom'
import { Loader2, ShieldAlert } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

export default function ProtectedRoute({ children }) {
  const { isAuthenticated, loading, supabaseConfigured } = useAuth()
  const location = useLocation()

  if (loading) {
    return (
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-3 text-slate-600">
        <Loader2 className="w-6 h-6 animate-spin text-orange-600" />
        <p className="text-sm font-medium">Checking session…</p>
      </div>
    )
  }

  if (!supabaseConfigured) {
    return (
      <div className="min-h-[60vh] flex items-center justify-center px-4">
        <div className="max-w-md w-full rounded-3xl p-6 bg-white border border-amber-200 shadow-sm text-center space-y-3">
          <div className="w-12 h-12 rounded-2xl bg-amber-50 border border-amber-200 text-amber-700 mx-auto flex items-center justify-center">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <h2 className="text-lg font-black text-slate-900">Supabase Setup Required</h2>
          <p className="text-xs text-slate-600 leading-relaxed">
            Set <code className="font-mono bg-slate-100 px-1 rounded">VITE_SUPABASE_URL</code> and{' '}
            <code className="font-mono bg-slate-100 px-1 rounded">VITE_SUPABASE_PUBLISHABLE_KEY</code> in{' '}
            <code className="font-mono bg-slate-100 px-1 rounded">frontend/.env</code> to enable authentication and protected features.
          </p>
        </div>
      </div>
    )
  }

  if (!isAuthenticated) {
    const next = encodeURIComponent(`${location.pathname}${location.search}`)
    return <Navigate to={`/login?next=${next}`} replace />
  }

  return children
}
