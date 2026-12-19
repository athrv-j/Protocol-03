import { useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

export default function AuthCallback() {
  const { loading, isAuthenticated, recoveryMode } = useAuth()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const next = searchParams.get('next') || '/analyze'

  useEffect(() => {
    if (loading) return
    if (recoveryMode) {
      navigate('/reset-password', { replace: true })
      return
    }
    if (isAuthenticated) {
      navigate(next.startsWith('/') ? next : '/analyze', { replace: true })
    } else {
      const timer = setTimeout(() => {
        navigate(`/login?next=${encodeURIComponent(next)}`, { replace: true })
      }, 1500)
      return () => clearTimeout(timer)
    }
  }, [loading, isAuthenticated, recoveryMode, next, navigate])

  return (
    <div className="min-h-[70vh] flex flex-col items-center justify-center gap-3 text-slate-600 px-4">
      <Loader2 className="w-7 h-7 animate-spin text-orange-600" />
      <p className="text-sm font-semibold">Completing email verification…</p>
    </div>
  )
}
