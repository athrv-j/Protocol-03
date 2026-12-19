import { useEffect, useState, useCallback } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import {
  Users,
  Plus,
  Mail,
  AtSign,
  CheckCircle2,
  XCircle,
  Loader2,
  Trash2,
  LogOut,
  ExternalLink,
  Bell,
  Settings,
  RefreshCw,
  Search,
  Edit3,
  Shield,
} from 'lucide-react'
import { api, extractApiError } from '../lib/api'
import { useAuth } from '../context/AuthContext'

const VERDICT_BADGE = {
  SCAM: 'bg-red-50 text-red-700 border-red-200',
  SUSPICIOUS: 'bg-amber-50 text-amber-800 border-amber-200',
  CANT_BE_SURE: 'bg-slate-100 text-slate-700 border-slate-300',
  LOOKS_SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
}

export default function FamilyGroupPanel() {
  const { user } = useAuth()
  const [families, setFamilies] = useState([])
  const [selectedFamilyId, setSelectedFamilyId] = useState('')
  const [familyDetail, setFamilyDetail] = useState(null)
  const [myInvitations, setMyInvitations] = useState([])
  const [adminInvitations, setAdminInvitations] = useState([])
  const [analyses, setAnalyses] = useState([])
  const [alerts, setAlerts] = useState([])
  const [activity, setActivity] = useState([])
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState('dashboard')

  // Create / Rename family
  const [newFamilyName, setNewFamilyName] = useState('')
  const [creatingFamily, setCreatingFamily] = useState(false)
  const [renameValue, setRenameValue] = useState('')
  const [editingName, setEditingName] = useState(false)

  // Invites
  const [inviteEmail, setInviteEmail] = useState('')
  const [sendingEmail, setSendingEmail] = useState(false)
  const [lookupUsername, setLookupUsername] = useState('')
  const [lookupResult, setLookupResult] = useState(null)
  const [sendingUsername, setSendingUsername] = useState(false)

  // Filters
  const [filterMember, setFilterMember] = useState('')
  const [filterVerdict, setFilterVerdict] = useState('')
  const [filterCategory, setFilterCategory] = useState('')
  const [filterDateFrom, setFilterDateFrom] = useState('')

  // Sharing preferences for selected family
  const [prefAnalyses, setPrefAnalyses] = useState(false)
  const [prefAlerts, setPrefAlerts] = useState(false)
  const [prefFullText, setPrefFullText] = useState(false)
  const [savingPrefs, setSavingPrefs] = useState(false)

  // Pending invite acceptance consent state
  const [inviteConsent, setInviteConsent] = useState({})

  const loadTopLevel = useCallback(async () => {
    try {
      const [famRes, invRes] = await Promise.all([
        api.get('/families'),
        api.get('/family-invitations'),
      ])
      const fams = famRes.data?.families || []
      setFamilies(fams)
      setMyInvitations(invRes.data?.invitations || [])
      setSelectedFamilyId((prev) => {
        if (prev && fams.some((f) => f.id === prev)) return prev
        return fams[0]?.id || ''
      })
    } catch (err) {
      toast.error(extractApiError(err, 'Could not load family data.'))
    } finally {
      setLoading(false)
    }
  }, [])

  const loadSelectedFamily = useCallback(async (famId) => {
    if (!famId) {
      setFamilyDetail(null)
      setAnalyses([])
      setAlerts([])
      setActivity([])
      setAdminInvitations([])
      return
    }
    try {
      const params = new URLSearchParams()
      if (filterMember) params.set('member_user_id', filterMember)
      if (filterVerdict) params.set('verdict', filterVerdict)
      if (filterCategory) params.set('category', filterCategory)
      if (filterDateFrom) params.set('date_from', filterDateFrom)

      const [detRes, aRes, alRes, actRes] = await Promise.all([
        api.get(`/families/${famId}`),
        api.get(`/families/${famId}/analyses?${params.toString()}`),
        api.get(`/families/${famId}/alerts`),
        api.get(`/families/${famId}/activity`),
      ])
      const det = detRes.data
      setFamilyDetail(det)
      setRenameValue(det?.name || '')
      setPrefAnalyses(Boolean(det?.my_membership?.share_future_analyses))
      setPrefAlerts(Boolean(det?.my_membership?.share_alert_summaries))
      setPrefFullText(Boolean(det?.my_membership?.share_full_message_text))
      setAnalyses(aRes.data?.analyses || [])
      setAlerts(alRes.data?.alerts || [])
      setActivity(actRes.data?.activity || [])

      if (det?.my_membership?.role === 'ADMIN') {
        const invAdmin = await api.get(`/families/${famId}/invitations`)
        setAdminInvitations(invAdmin.data?.invitations || [])
      } else {
        setAdminInvitations([])
      }
    } catch (err) {
      toast.error(extractApiError(err, 'Could not load family group details.'))
    }
  }, [filterMember, filterVerdict, filterCategory, filterDateFrom])

  useEffect(() => {
    loadTopLevel()
  }, [loadTopLevel])

  useEffect(() => {
    loadSelectedFamily(selectedFamilyId)
  }, [selectedFamilyId, loadSelectedFamily])

  const handleCreateFamily = async (e) => {
    e.preventDefault()
    if (newFamilyName.trim().length < 2) {
      toast.error('Family name must be at least 2 characters.')
      return
    }
    setCreatingFamily(true)
    try {
      const res = await api.post('/families', { name: newFamilyName.trim() })
      setNewFamilyName('')
      toast.success('Family protection group created!')
      await loadTopLevel()
      if (res.data?.id) setSelectedFamilyId(res.data.id)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not create family group.'))
    } finally {
      setCreatingFamily(false)
    }
  }

  const handleRenameFamily = async () => {
    if (!selectedFamilyId || renameValue.trim().length < 2) return
    try {
      await api.patch(`/families/${selectedFamilyId}`, { name: renameValue.trim() })
      setEditingName(false)
      toast.success('Family name updated!')
      await loadTopLevel()
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not rename family.'))
    }
  }

  const handleInviteEmail = async (e) => {
    e.preventDefault()
    if (!selectedFamilyId || !inviteEmail.trim()) return
    setSendingEmail(true)
    try {
      const res = await api.post(`/families/${selectedFamilyId}/invitations/email`, {
        email: inviteEmail.trim(),
      })
      setInviteEmail('')
      const msg = res.data?.delivery?.message || 'Invitation created!'
      toast.success(msg)
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not send email invitation.'))
    } finally {
      setSendingEmail(false)
    }
  }

  const handleLookupUsername = async () => {
    const clean = lookupUsername.trim().toLowerCase()
    if (clean.length < 3) {
      toast.error('Enter at least 3 characters.')
      return
    }
    setLookupResult(null)
    try {
      const res = await api.get(`/profiles/username/${encodeURIComponent(clean)}`)
      setLookupResult(res.data)
    } catch (err) {
      toast.error(extractApiError(err, 'Username not found.'))
    }
  }

  const handleInviteUsername = async () => {
    if (!selectedFamilyId || !lookupResult?.username) return
    setSendingUsername(true)
    try {
      await api.post(`/families/${selectedFamilyId}/invitations/username`, {
        username: lookupResult.username,
      })
      toast.success(`Invitation sent to @${lookupResult.username}!`)
      setLookupUsername('')
      setLookupResult(null)
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not send username invitation.'))
    } finally {
      setSendingUsername(false)
    }
  }

  const handleRespondInvite = async (invId, action) => {
    try {
      if (action === 'accept') {
        const consent = inviteConsent[invId] || { analyses: false, alerts: false, fullText: false }
        await api.post(`/family-invitations/${invId}/accept`, {
          share_future_analyses: Boolean(consent.analyses),
          share_alert_summaries: Boolean(consent.alerts),
          share_full_message_text: Boolean(consent.fullText),
        })
        toast.success('Joined family group!')
      } else {
        await api.post(`/family-invitations/${invId}/decline`)
        toast.success('Invitation declined.')
      }
      await loadTopLevel()
      if (selectedFamilyId) await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, `Could not ${action} invitation.`))
    }
  }

  const handleAdminInviteAction = async (invId, action) => {
    try {
      await api.post(`/family-invitations/${invId}/${action}`)
      toast.success(`Invitation ${action === 'revoke' ? 'revoked' : 'resent'}.`)
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, `Failed to ${action} invitation.`))
    }
  }

  const handleRemoveMember = async (memberUserId, memberName) => {
    if (!window.confirm(`Remove ${memberName} from this family group? Their personal records will remain intact.`)) return
    try {
      await api.delete(`/families/${selectedFamilyId}/members/${memberUserId}`)
      toast.success('Member removed. Their family visibility ended immediately.')
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not remove member.'))
    }
  }

  const handleLeaveFamily = async () => {
    if (!window.confirm('Leave this family group? You will lose access to shared family history, while keeping all your own analyses.')) return
    try {
      await api.post(`/families/${selectedFamilyId}/leave`)
      toast.success('You left the family group.')
      setSelectedFamilyId('')
      await loadTopLevel()
    } catch (err) {
      toast.error(extractApiError(err, 'Could not leave family group.'))
    }
  }

  const handleSavePreferences = async () => {
    setSavingPrefs(true)
    try {
      await api.patch(`/families/${selectedFamilyId}/preferences`, {
        share_future_analyses: prefAnalyses,
        share_alert_summaries: prefAlerts,
        share_full_message_text: prefFullText,
      })
      toast.success('Sharing preferences updated!')
      await loadSelectedFamily(selectedFamilyId)
    } catch (err) {
      toast.error(extractApiError(err, 'Could not update preferences.'))
    } finally {
      setSavingPrefs(false)
    }
  }

  const isAdmin = familyDetail?.my_membership?.role === 'ADMIN'
  const pendingIncoming = myInvitations.filter((i) => i.status === 'PENDING')

  if (loading) {
    return (
      <div className="rounded-3xl p-8 bg-white border border-slate-200 flex items-center justify-center gap-2 text-slate-600">
        <Loader2 className="w-5 h-5 animate-spin text-orange-600" />
        <span className="text-sm font-medium">Loading your Family Shield groups…</span>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* ── Incoming Pending Invitations ─────────────────────────────────── */}
      {pendingIncoming.length > 0 && (
        <div className="rounded-3xl p-5 bg-orange-50/70 border border-orange-200 space-y-3">
          <h2 className="text-sm font-black text-orange-950 flex items-center gap-2">
            <Bell className="w-4 h-4 text-orange-600" /> Pending Family Invitations ({pendingIncoming.length})
          </h2>
          <div className="space-y-3">
            {pendingIncoming.map((inv) => {
              const c = inviteConsent[inv.id] || { analyses: false, alerts: false, fullText: false }
              return (
                <div key={inv.id} className="rounded-2xl p-4 bg-white border border-orange-200 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <p className="font-bold text-slate-900">
                      {inv.inviter_full_name} invited you to join <span className="text-orange-700">{inv.family_name}</span>
                    </p>
                    <span className="text-[10px] text-slate-500">
                      Expires {new Date(inv.expires_at).toLocaleDateString()}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] text-slate-700">
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={c.analyses}
                        onChange={(e) => setInviteConsent((p) => ({ ...p, [inv.id]: { ...c, analyses: e.target.checked } }))}
                        className="accent-orange-600"
                      />
                      Share future analyses
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={c.alerts}
                        onChange={(e) => setInviteConsent((p) => ({ ...p, [inv.id]: { ...c, alerts: e.target.checked } }))}
                        className="accent-orange-600"
                      />
                      Share safety alerts
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={c.fullText}
                        onChange={(e) => setInviteConsent((p) => ({ ...p, [inv.id]: { ...c, fullText: e.target.checked } }))}
                        className="accent-orange-600"
                      />
                      Share full message text
                    </label>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => handleRespondInvite(inv.id, 'accept')}
                      className="px-3.5 py-1.5 rounded-xl bg-orange-600 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Accept &amp; Join
                    </button>
                    <button
                      onClick={() => handleRespondInvite(inv.id, 'decline')}
                      className="px-3.5 py-1.5 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Decline
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* ── Family Selector & Create Family Bar ──────────────────────────── */}
      <div className="rounded-3xl p-5 bg-white border border-slate-200 shadow-sm flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-orange-50 border border-orange-200 text-orange-600 flex items-center justify-center">
            <Users className="w-5 h-5" />
          </div>
          {families.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedFamilyId}
                onChange={(e) => setSelectedFamilyId(e.target.value)}
                className="px-3.5 py-2 rounded-xl border border-slate-300 bg-white text-sm font-bold text-slate-900 focus:outline-none focus:ring-2 focus:ring-orange-500"
              >
                {families.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name} ({f.my_membership?.role})
                  </option>
                ))}
              </select>
              {isAdmin && !editingName && (
                <button
                  onClick={() => setEditingName(true)}
                  className="p-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-600 cursor-pointer"
                  title="Rename family"
                >
                  <Edit3 className="w-4 h-4" />
                </button>
              )}
              {isAdmin && editingName && (
                <div className="flex items-center gap-1.5">
                  <input
                    value={renameValue}
                    onChange={(e) => setRenameValue(e.target.value)}
                    className="px-3 py-1.5 rounded-xl border border-slate-300 text-xs"
                  />
                  <button onClick={handleRenameFamily} className="px-3 py-1.5 rounded-xl bg-orange-600 text-white text-xs font-bold cursor-pointer">Save</button>
                  <button onClick={() => setEditingName(false)} className="px-2 py-1.5 text-xs text-slate-500 cursor-pointer">Cancel</button>
                </div>
              )}
            </div>
          ) : (
            <div>
              <p className="text-sm font-black text-slate-900">No Family Group Yet</p>
              <p className="text-xs text-slate-500">Create a family group to share scam verdicts &amp; alerts securely.</p>
            </div>
          )}
        </div>

        <form onSubmit={handleCreateFamily} className="flex items-center gap-2">
          <input
            type="text"
            value={newFamilyName}
            onChange={(e) => setNewFamilyName(e.target.value)}
            placeholder="New family name..."
            className="px-3.5 py-2 rounded-xl border border-slate-300 text-xs focus:outline-none focus:ring-2 focus:ring-orange-500 w-48"
          />
          <button
            type="submit"
            disabled={creatingFamily}
            className="px-3.5 py-2 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            {creatingFamily ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
            Create Family
          </button>
        </form>
      </div>

      {/* ── Selected Family Tabs & Content ───────────────────────────────── */}
      {familyDetail && (
        <div className="rounded-3xl p-5 sm:p-6 bg-white border border-slate-200 shadow-sm space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
            <div className="flex flex-wrap gap-1.5 text-xs font-bold">
              {[
                { id: 'dashboard', label: 'Shared Activity' },
                { id: 'members', label: `Members (${familyDetail.members?.length || 0})` },
                { id: 'alerts', label: `Alerts (${alerts.length})` },
                ...(isAdmin ? [{ id: 'invite', label: 'Invite & Pending' }] : []),
                { id: 'settings', label: 'Privacy Settings' },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setActiveTab(t.id)}
                  className={`px-3 py-1.5 rounded-xl cursor-pointer transition-colors ${
                    activeTab === t.id
                      ? 'bg-orange-50 text-orange-700 border border-orange-200'
                      : 'text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <button
              onClick={handleLeaveFamily}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold text-red-600 hover:bg-red-50 border border-transparent hover:border-red-200 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> Leave Family
            </button>
          </div>

          {/* Tab 1: Shared Activity & Scam History */}
          {activeTab === 'dashboard' && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                  <p className="text-[10px] font-bold uppercase text-slate-500">Members</p>
                  <p className="text-xl font-black text-slate-900">{familyDetail.members?.length || 0}</p>
                </div>
                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                  <p className="text-[10px] font-bold uppercase text-slate-500">Shared Checks</p>
                  <p className="text-xl font-black text-slate-900">{analyses.length}</p>
                </div>
                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                  <p className="text-[10px] font-bold uppercase text-slate-500">Family Alerts</p>
                  <p className="text-xl font-black text-orange-600">{alerts.length}</p>
                </div>
                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                  <p className="text-[10px] font-bold uppercase text-slate-500">Recent Events</p>
                  <p className="text-xl font-black text-slate-900">{activity.length}</p>
                </div>
              </div>

              {/* Filters */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <select value={filterMember} onChange={(e) => setFilterMember(e.target.value)} className="px-3 py-2 rounded-xl border border-slate-300 bg-white">
                  <option value="">All Members</option>
                  {(familyDetail.members || []).map((m) => (
                    <option key={m.user_id} value={m.user_id}>
                      {m.full_name} (@{m.username})
                    </option>
                  ))}
                </select>
                <select value={filterVerdict} onChange={(e) => setFilterVerdict(e.target.value)} className="px-3 py-2 rounded-xl border border-slate-300 bg-white">
                  <option value="">All Verdicts</option>
                  <option value="SCAM">SCAM</option>
                  <option value="SUSPICIOUS">SUSPICIOUS</option>
                  <option value="CANT_BE_SURE">CANT_BE_SURE</option>
                  <option value="LOOKS_SAFE">LOOKS_SAFE</option>
                </select>
                <input
                  type="text"
                  placeholder="Category (e.g. INVESTMENT)"
                  value={filterCategory}
                  onChange={(e) => setFilterCategory(e.target.value.toUpperCase())}
                  className="px-3 py-2 rounded-xl border border-slate-300"
                />
                <input
                  type="date"
                  value={filterDateFrom}
                  onChange={(e) => setFilterDateFrom(e.target.value)}
                  className="px-3 py-2 rounded-xl border border-slate-300"
                />
              </div>

              {analyses.length === 0 ? (
                <p className="text-xs text-slate-500 py-6 text-center">
                  No shared family scam checks yet. Enable sharing in Privacy Settings to share future checks.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {analyses.map((item) => (
                    <div key={item.analysis_id} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`text-[10px] font-black uppercase px-2 py-0.5 rounded-full border ${VERDICT_BADGE[item.verdict] || VERDICT_BADGE.CANT_BE_SURE}`}>
                            {item.verdict || item.overall_risk || 'UNKNOWN'}
                          </span>
                          <span className="text-xs font-black text-slate-900">
                            {item.risk_score ?? '—'}/100 · {(item.scam_category || 'UNKNOWN').replace(/_/g, ' ')}
                          </span>
                          <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-white border border-slate-200 text-slate-600">
                            SHARED
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-600">
                          Owner: <strong>{item.owner_full_name}</strong> (@{item.owner_username || 'user'}) ·{' '}
                          {new Date(item.created_at).toLocaleString()}
                        </p>
                        <p className="text-[11px] text-slate-500 italic">{item.input_text_preview}</p>
                      </div>
                      <Link
                        to={`/result/${item.analysis_id}`}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white hover:bg-orange-50 border border-slate-200 text-xs font-bold text-orange-700 whitespace-nowrap self-start sm:self-center"
                      >
                        <Shield className="w-3.5 h-3.5" /> Trust Passport <ExternalLink className="w-3 h-3" />
                      </Link>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Tab 2: Members */}
          {activeTab === 'members' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(familyDetail.members || []).map((m) => (
                <div key={m.user_id} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 flex items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-black text-slate-900">{m.full_name}</span>
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${m.role === 'ADMIN' ? 'bg-orange-50 text-orange-700 border-orange-200' : 'bg-white text-slate-600 border-slate-200'}`}>
                        {m.role}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 font-mono">@{m.username || 'user'}</p>
                    <p className="text-[11px] text-slate-600">
                      Shared Checks: <strong>{m.shared_check_count}</strong> · Alerts: <strong>{m.shared_alert_count}</strong>
                    </p>
                    <button
                      onClick={() => {
                        setFilterMember(m.user_id)
                        setActiveTab('dashboard')
                      }}
                      className="text-[11px] font-bold text-orange-600 hover:underline cursor-pointer"
                    >
                      View Member History →
                    </button>
                  </div>
                  {isAdmin && m.user_id !== user?.id && (
                    <button
                      onClick={() => handleRemoveMember(m.user_id, m.full_name)}
                      className="p-2 rounded-xl text-red-600 hover:bg-red-50 border border-transparent hover:border-red-200 cursor-pointer"
                      title="Remove member"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Tab 3: Family Alerts */}
          {activeTab === 'alerts' && (
            <div className="space-y-2.5">
              {alerts.length === 0 ? (
                <p className="text-xs text-slate-500 py-6 text-center">No shared alerts in this family yet.</p>
              ) : (
                alerts.map((al) => (
                  <div key={al.id} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 text-xs space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-black text-slate-900">
                        {al.verdict} · {al.impersonation_risk} Impersonation Risk · {(al.scam_category || 'UNKNOWN').replace(/_/g, ' ')}
                      </span>
                      <span className="text-[11px] text-slate-500">
                        {al.owner_full_name} (@{al.owner_username}) · {new Date(al.created_at).toLocaleDateString()}
                      </span>
                    </div>
                    <p className="text-slate-700">{al.sanitized_summary}</p>
                    {al.analysis_id && (
                      <Link to={`/result/${al.analysis_id}`} className="inline-flex items-center gap-1 font-bold text-orange-600 hover:underline">
                        Open Trust Passport <ExternalLink className="w-3 h-3" />
                      </Link>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {/* Tab 4: Admin Invite & Pending */}
          {activeTab === 'invite' && isAdmin && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <form onSubmit={handleInviteEmail} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-3">
                  <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
                    <Mail className="w-4 h-4 text-orange-600" /> Invite by Email
                  </h3>
                  <input
                    type="email"
                    required
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="family.member@example.com"
                    className="w-full px-3.5 py-2 rounded-xl border border-slate-300 bg-white text-sm"
                  />
                  <button type="submit" disabled={sendingEmail} className="px-4 py-2 rounded-xl bg-orange-600 text-white text-xs font-bold cursor-pointer disabled:opacity-60">
                    {sendingEmail ? 'Sending…' : 'Send Email Invitation'}
                  </button>
                </form>

                <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-3">
                  <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
                    <AtSign className="w-4 h-4 text-orange-600" /> Invite by Username
                  </h3>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={lookupUsername}
                      onChange={(e) => setLookupUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, ''))}
                      placeholder="exact_username"
                      className="flex-1 px-3.5 py-2 rounded-xl border border-slate-300 bg-white text-sm font-mono"
                    />
                    <button type="button" onClick={handleLookupUsername} className="px-3 py-2 rounded-xl bg-white border border-slate-300 text-xs font-bold flex items-center gap-1 cursor-pointer">
                      <Search className="w-3.5 h-3.5" /> Find
                    </button>
                  </div>
                  {lookupResult && (
                    <div className="p-3 rounded-xl bg-white border border-emerald-200 flex items-center justify-between text-xs">
                      <span>
                        <strong>{lookupResult.full_name}</strong> (@{lookupResult.username})
                      </span>
                      <button
                        type="button"
                        onClick={handleInviteUsername}
                        disabled={sendingUsername}
                        className="px-3 py-1 rounded-lg bg-orange-600 text-white font-bold cursor-pointer"
                      >
                        Send Invite
                      </button>
                    </div>
                  )}
                </div>
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-black uppercase text-slate-500">Sent Invitations</h4>
                {adminInvitations.length === 0 ? (
                  <p className="text-xs text-slate-500">No invitations sent yet.</p>
                ) : (
                  adminInvitations.map((inv) => (
                    <div key={inv.id} className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div>
                        <span className="font-bold text-slate-900">
                          {inv.invitee_email || `@${inv.invitee_username || 'user'}`}
                        </span>
                        <span className="ml-2 text-[10px] font-bold px-2 py-0.5 rounded-full bg-white border border-slate-200">
                          {inv.status}
                        </span>
                      </div>
                      <div className="flex gap-1.5">
                        {(inv.status === 'PENDING' || inv.status === 'EXPIRED') && (
                          <button onClick={() => handleAdminInviteAction(inv.id, 'resend')} className="px-2.5 py-1 rounded-lg bg-white border border-slate-300 font-bold flex items-center gap-1 cursor-pointer">
                            <RefreshCw className="w-3 h-3" /> Resend
                          </button>
                        )}
                        {inv.status === 'PENDING' && (
                          <button onClick={() => handleAdminInviteAction(inv.id, 'revoke')} className="px-2.5 py-1 rounded-lg bg-red-50 border border-red-200 text-red-700 font-bold cursor-pointer">
                            Revoke
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* Tab 5: Privacy & Sharing Preferences */}
          {activeTab === 'settings' && (
            <div className="space-y-4 max-w-xl">
              <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
                <Settings className="w-4 h-4 text-orange-600" /> My Sharing Preferences for {familyDetail.name}
              </h3>
              <label className="flex items-start gap-3 p-3.5 rounded-2xl bg-slate-50 border border-slate-200 text-xs cursor-pointer">
                <input type="checkbox" checked={prefAnalyses} onChange={(e) => setPrefAnalyses(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>
                  <strong>Auto-share future scam analysis summaries</strong><br />
                  Shares verdict, risk score, category, and timestamp with this family group. Original ownership stays with you.
                </span>
              </label>
              <label className="flex items-start gap-3 p-3.5 rounded-2xl bg-slate-50 border border-slate-200 text-xs cursor-pointer">
                <input type="checkbox" checked={prefAlerts} onChange={(e) => setPrefAlerts(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>
                  <strong>Share sanitized family alerts</strong><br />
                  Phone numbers, UPI IDs, URLs, and secrets are automatically stripped from alerts.
                </span>
              </label>
              <label className="flex items-start gap-3 p-3.5 rounded-2xl bg-slate-50 border border-slate-200 text-xs cursor-pointer">
                <input type="checkbox" checked={prefFullText} onChange={(e) => setPrefFullText(e.target.checked)} className="mt-0.5 accent-orange-600" />
                <span>
                  <strong>Share full submitted message text</strong><br />
                  Only enable if you want family members to read the exact message text you submitted.
                </span>
              </label>
              <button
                onClick={handleSavePreferences}
                disabled={savingPrefs}
                className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-xs font-bold cursor-pointer disabled:opacity-60"
              >
                {savingPrefs ? 'Saving…' : 'Save Sharing Preferences'}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
