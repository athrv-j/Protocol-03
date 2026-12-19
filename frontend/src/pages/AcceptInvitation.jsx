import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams, Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { Users, CheckCircle2, XCircle, Loader2, ShieldCheck } from 'lucide-react'
import { api, extractApiError } from '../lib/api'

export default function AcceptInvitation() {
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const token = searchParams.get('token') || ''

  const [preview, setPreview] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  // Explicit opt-in consent defaults (all unchecked until user approves)
  const [shareAnalyses, setShareAnalyses] = useState(false)
  const [shareAlerts, setShareAlerts] = useState(false)
  const [shareFullText, setShareFullText] = useState(false)

  useEffect(() => {
    if (!token) {
      setError('Missing invitation token.')
      setLoading(false)
      return
    }
    api
      .get('/family-invitations/preview', { params: { token } })
      .then((res) => {
        setPreview(res.data)
        setLoading(false)
      })
      .catch((err) => {
        setError(extractApiError(err, 'Invitation could not be loaded or has expired.'))
        setLoading(false)
      })
  }, [token])

  const handleAccept = async () => {
    if (!preview?.invitation_id) return
    setSubmitting(true)
    try {
      await api.post(`/family-invitations/${preview.invitation_id}/accept`, {
        share_future_analyses: shareAnalyses,
        share_alert_summaries: shareAlerts,
        share_full_message_text: shareFullText,
      })
      toast.success(`Joined ${preview.family_name}!`)
      navigate('/family-shield', { replace: true })
    } catch (err) {
      toast.error(extractApiError(err, 'Could not accept invitation.'))
    } finally {
      setSubmitting(false)
    }
  }

  const handleDecline = async () => {
    if (!preview?.invitation_id) return
    setSubmitting(true)
    try {
      await api.post(`/family-invitations/${preview.invitation_id}/decline`)
      toast.success('Invitation declined.')
      navigate('/family-shield', { replace: true })
    } catch (err) {
      toast.error(extractApiError(err, 'Could not decline invitation.'))
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) {
    return (
      <div className="min-h-[60vh] flex items-center justify-center">
        <Loader2 className="w-6 h-6 animate-spin text-orange-600" />
      </div>
    )
  }

  if (error || !preview) {
    return (
      <div className="min-h-[60vh] flex items-center justify-center px-4">
        <div className="max-w-md w-full rounded-3xl p-6 bg-white border border-red-200 text-center space-y-3">
          <XCircle className="w-10 h-10 text-red-500 mx-auto" />
          <h1 className="text-xl font-black text-slate-900">Invitation Unavailable</h1>
          <p className="text-xs text-slate-600">{error}</p>
          <Link to="/family-shield" className="inline-block px-4 py-2 rounded-xl bg-orange-600 text-white text-xs font-bold">
            Go to Family Shield
          </Link>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-[70vh] flex items-center justify-center px-4 py-12">
      <div className="max-w-lg w-full rounded-3xl p-6 sm:p-8 bg-white border border-orange-200 shadow-sm space-y-5">
        <div className="text-center space-y-2">
          <div className="w-12 h-12 rounded-2xl bg-orange-50 border border-orange-200 text-orange-600 mx-auto flex items-center justify-center">
            <Users className="w-6 h-6" />
          </div>
          <h1 className="text-2xl font-black text-slate-900">Family Shield Invitation</h1>
          <p className="text-sm text-slate-600">
            <strong>{preview.inviter_full_name}</strong> invited you to join{' '}
            <strong>{preview.family_name}</strong>.
          </p>
          <p className="text-[11px] text-slate-500">
            Status: <strong>{preview.status}</strong> · Expires:{' '}
            {preview.expires_at ? new Date(preview.expires_at).toLocaleString() : '—'}
          </p>
        </div>

        {preview.status === 'PENDING' && (
          <>
            <div className="rounded-2xl p-4 bg-slate-50 border border-slate-200 space-y-2.5 text-xs">
              <p className="font-black text-slate-900 flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-600" /> Choose your sharing preferences
              </p>
              <label className="flex items-start gap-2.5 cursor-pointer text-slate-700">
                <input type="checkbox" checked={shareAnalyses} onChange={(e) => setShareAnalyses(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>Automatically share future scam analysis summaries (verdict, risk score, category, timestamp).</span>
              </label>
              <label className="flex items-start gap-2.5 cursor-pointer text-slate-700">
                <input type="checkbox" checked={shareAlerts} onChange={(e) => setShareAlerts(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>Share sanitized safety alerts with this family group.</span>
              </label>
              <label className="flex items-start gap-2.5 cursor-pointer text-slate-700">
                <input type="checkbox" checked={shareFullText} onChange={(e) => setShareFullText(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>Share full submitted message text (optional — leave unchecked to hide raw text).</span>
              </label>
              <p className="text-[10px] text-slate-500">
                You retain ownership of all your analyses and can change preferences or leave at any time.
              </p>
            </div>

            <div className="flex gap-3">
              <button
                onClick={handleAccept}
                disabled={submitting}
                className="flex-1 py-2.5 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-sm font-bold flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
              >
                <CheckCircle2 className="w-4 h-4" /> Accept &amp; Join
              </button>
              <button
                onClick={handleDecline}
                disabled={submitting}
                className="px-4 py-2.5 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-sm font-bold cursor-pointer disabled:opacity-60"
              >
                Decline
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
