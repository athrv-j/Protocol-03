import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { User, Save, Loader2, Shield, ExternalLink, Bell, History } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { api, extractApiError } from '../lib/api'

export default function Profile() {
  const { user, profile, preferences, refreshProfile, signOut } = useAuth()
  const [fullName, setFullName] = useState('')
  const [username, setUsername] = useState('')
  const [emailNotifications, setEmailNotifications] = useState(true)
  const [inAppNotifications, setInAppNotifications] = useState(true)
  const [saving, setSaving] = useState(false)

  const [analyses, setAnalyses] = useState([])
  const [alerts, setAlerts] = useState([])
  const [loadingHistory, setLoadingHistory] = useState(true)

  useEffect(() => {
    setFullName(profile?.full_name || '')
    setUsername(profile?.username || '')
    setEmailNotifications(preferences?.email_notifications ?? true)
    setInAppNotifications(preferences?.in_app_notifications ?? true)
  }, [profile, preferences])

  useEffect(() => {
    let active = true
    Promise.all([
      api.get('/my/analyses?limit=20').catch(() => ({ data: { analyses: [] } })),
      api.get('/my/alerts?limit=20').catch(() => ({ data: { alerts: [] } })),
    ]).then(([aRes, alRes]) => {
      if (!active) return
      setAnalyses(aRes.data?.analyses || [])
      setAlerts(alRes.data?.alerts || [])
      setLoadingHistory(false)
    })
    return () => {
      active = false
    }
  }, [])

  const handleSave = async (e) => {
    e.preventDefault()
    setSaving(true)
    try {
      await api.patch('/profile', {
        full_name: fullName.trim(),
        username: username.trim().toLowerCase(),
        preferences: {
          email_notifications: emailNotifications,
          in_app_notifications: inAppNotifications,
        },
      })
      await refreshProfile()
      toast.success('Profile updated!')
    } catch (err) {
      toast.error(extractApiError(err, 'Could not update profile.'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="min-h-screen px-4 pt-8 pb-24 max-w-5xl mx-auto space-y-6">
      <div className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="w-12 h-12 rounded-2xl bg-orange-50 border border-orange-200 text-orange-600 flex items-center justify-center">
            <User className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-black text-slate-900">{profile?.full_name || 'Your Profile'}</h1>
            <p className="text-xs text-slate-500 font-mono">
              @{profile?.username || 'unset'} · {user?.email}
            </p>
          </div>
        </div>
        <button
          onClick={() => signOut()}
          className="px-4 py-2 rounded-xl border border-slate-200 bg-slate-50 hover:bg-red-50 hover:border-red-200 hover:text-red-700 text-xs font-bold cursor-pointer transition-colors"
        >
          Sign Out
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleSave} className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4">
          <h2 className="text-lg font-black text-slate-900">Account & Notification Settings</h2>
          <div className="space-y-1">
            <label className="text-xs font-bold text-slate-700">Full Name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-orange-500"
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-bold text-slate-700">Unique RAKSHAK Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, ''))}
              className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-orange-500"
            />
            <p className="text-[10px] text-slate-500">Used by family admins to send you private invitations.</p>
          </div>
          <div className="space-y-2 pt-1">
            <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={emailNotifications}
                onChange={(e) => setEmailNotifications(e.target.checked)}
                className="accent-orange-600"
              />
              Receive email notifications for family invitations
            </label>
            <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={inAppNotifications}
                onChange={(e) => setInAppNotifications(e.target.checked)}
                className="accent-orange-600"
              />
              Show in-app alerts & invitation notifications
            </label>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-xs font-bold cursor-pointer disabled:opacity-60"
          >
            {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            Save Profile
          </button>
        </form>

        <div className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-black text-slate-900 flex items-center gap-2">
              <Bell className="w-5 h-5 text-orange-600" /> My Recent Alerts
            </h2>
            <span className="text-xs font-bold text-slate-500">{alerts.length}</span>
          </div>
          {loadingHistory ? (
            <Loader2 className="w-5 h-5 animate-spin text-orange-600" />
          ) : alerts.length === 0 ? (
            <p className="text-xs text-slate-500">No personal alerts yet. Analyze a message to generate alerts.</p>
          ) : (
            <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
              {alerts.map((al) => (
                <div key={al.id} className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-black text-slate-800">{al.verdict} · {(al.scam_category || 'UNKNOWN').replace(/_/g, ' ')}</span>
                    <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-white border border-slate-200 text-slate-600">
                      {al.family_id ? 'SHARED' : 'PRIVATE'}
                    </span>
                  </div>
                  <p className="text-slate-600">{al.sanitized_summary}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-black text-slate-900 flex items-center gap-2">
            <History className="w-5 h-5 text-orange-600" /> My Private Analysis History
          </h2>
          <Link to="/analyze" className="inline-flex items-center gap-1.5 text-xs font-bold text-orange-600 hover:underline">
            <Shield className="w-3.5 h-3.5" /> New Check
          </Link>
        </div>
        {loadingHistory ? (
          <Loader2 className="w-5 h-5 animate-spin text-orange-600" />
        ) : analyses.length === 0 ? (
          <p className="text-xs text-slate-500">You have no saved analyses yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-4">Verdict</th>
                  <th className="py-2 pr-4">Score</th>
                  <th className="py-2 pr-4">Category</th>
                  <th className="py-2 pr-4">Visibility</th>
                  <th className="py-2 pr-4">Date</th>
                  <th className="py-2">Passport</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {analyses.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 pr-4 font-black text-slate-900">{a.verdict || a.overall_risk || '—'}</td>
                    <td className="py-2.5 pr-4 font-mono">{a.risk_score ?? '—'}/100</td>
                    <td className="py-2.5 pr-4">{(a.scam_category || 'UNKNOWN').replace(/_/g, ' ')}</td>
                    <td className="py-2.5 pr-4">
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
                        {a.is_public_shared ? 'PUBLIC LINK' : 'PRIVATE'}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-500">{a.created_at ? new Date(a.created_at).toLocaleDateString() : '—'}</td>
                    <td className="py-2.5">
                      <Link to={`/result/${a.id}`} className="inline-flex items-center gap-1 font-bold text-orange-600 hover:underline">
                        Open <ExternalLink className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
