import { useState } from 'react'
import { Link } from 'react-router-dom'
import { motion } from 'framer-motion'
import toast from 'react-hot-toast'
import { api } from '../lib/api'
import FamilyGroupPanel from '../components/FamilyGroupPanel'
import {
  Users,
  ShieldAlert,
  KeyRound,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  PhoneCall,
  Copy,
  Check,
  Loader2,
  ExternalLink,
  Info,
  ShieldCheck,
  Lock,
} from 'lucide-react'

// Clearly labelled FICTIONAL demonstration phrase — NEVER real user secrets, NEVER sent to Groq/backend.
const DEMO_PHRASE = 'BLUE MANGO 42'

const EMERGENCY_STEPS = [
  'Stop and do not transfer money immediately.',
  'End the suspicious call or stop replying to the urgent message if necessary.',
  'Contact the family member directly using a previously saved, known phone number.',
  'Independently contact another trusted family member to cross-check the claim.',
  'Verify the emergency through a reliable official source (e.g., official hospital desk or local police station).',
  'Report suspected cybercrime through official channels (cybercrime.gov.in or Helpline 1930) when appropriate.',
]

const SAFETY_TIPS = [
  {
    title: 'Agree on a Private Word Offline',
    detail: 'Pick a memorable family phrase in person — never post it online or share it over SMS/chat apps.',
  },
  {
    title: 'Always Call Back on the Old Number',
    detail: 'Voice clones and spoofed accounts sound real. Hang up and dial the previously saved number.',
  },
  {
    title: 'Secrecy Is a Major Red Flag',
    detail: 'Scammers often say "don’t tell anyone" so nobody in your family verifies the story.',
  },
  {
    title: 'Verify Panic Emergencies Independently',
    detail: 'Confirm hospital, accident, or police detention claims via official desks or another relative.',
  },
]

const SAMPLE_IMPERSONATION =
  "Hi Mom, I lost my phone and this is my new number. I'm at the police station after an accident — please don't tell Dad and transfer Rs 25,000 urgently."

export default function FamilyShield() {
  // Local-only fictional safe-word demo state (never stored, never sent to any API)
  const [demoAttempt, setDemoAttempt] = useState('')
  const [demoResult, setDemoResult] = useState(null)

  // Impersonation checker state (reuses existing POST /analyze/text pipeline)
  const [message, setMessage] = useState('')
  const [checking, setChecking] = useState(false)
  const [result, setResult] = useState(null)

  // Interactive emergency checklist
  const [checkedSteps, setCheckedSteps] = useState({})
  const [copiedAlert, setCopiedAlert] = useState(false)

  const handleTestDemoWord = (e) => {
    e.preventDefault()
    const normalized = demoAttempt.trim().replace(/\s+/g, ' ').toUpperCase()
    const matched = normalized === DEMO_PHRASE
    setDemoResult({
      matched,
      message: matched
        ? 'Fictional demo phrase matched! Remember: even a matching phrase alone is NOT sufficient proof of identity — always verify by calling back on a known number.'
        : 'Fictional demo phrase did NOT match. Treat this request as unverified and call the family member directly on their saved number.',
    })
  }

  const handleCheckMessage = async (e) => {
    e.preventDefault()
    if (message.trim().length < 5) {
      toast.error('Please enter a message to check.')
      return
    }
    setChecking(true)
    setResult(null)
    try {
      const res = await api.post('/analyze/text', { text: message.trim() })
      setResult(res.data)
    } catch (err) {
      const raw = err.response?.data?.detail
      const msg = typeof raw === 'string' ? raw : raw?.message || 'Unable to analyze message.'
      toast.error(msg)
    } finally {
      setChecking(false)
    }
  }

  const toggleStep = (idx) => {
    setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }))
  }

  const copySafetyAlert = (alertText) => {
    navigator.clipboard.writeText(alertText)
    setCopiedAlert(true)
    toast.success('Sanitized family safety alert copied!')
    setTimeout(() => setCopiedAlert(false), 2000)
  }

  const imp = result?.family_impersonation
  const uv = result?.unified_verdict
  const alert = result?.family_safety_alert

  return (
    <div className="min-h-screen px-4 pt-8 pb-24 bg-transparent text-slate-900">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* ── Header / Family Safety Overview ──────────────────────────────── */}
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-3xl p-6 sm:p-8 bg-gradient-to-br from-orange-50 via-white to-amber-50/50 border border-orange-200 shadow-sm"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-start gap-4">
              <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-orange-600 to-amber-600 text-white flex items-center justify-center flex-shrink-0 shadow-md shadow-orange-500/20">
                <Users className="w-6 h-6" />
              </div>
              <div>
                <span className="inline-flex items-center gap-1.5 text-[10px] font-black uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-orange-100 text-orange-800 border border-orange-200">
                  Phase 4 · Family Shield
                </span>
                <h1 className="text-2xl sm:text-3xl font-black tracking-tight text-slate-900 mt-1">
                  Family Shield & Safe-Word Demo
                </h1>
                <p className="text-sm text-slate-600 mt-1 max-w-2xl">
                  Learn how families can pause, verify, and stop impersonation, fake emergency, and secrecy scams before transferring money.
                </p>
              </div>
            </div>
            <a
              href="tel:1930"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-red-50 hover:bg-red-100 border border-red-200 text-red-700 text-xs font-bold flex-shrink-0 transition-colors"
            >
              <PhoneCall className="w-4 h-4" />
              Call 1930 Helpline
            </a>
          </div>
          <div className="mt-4 flex items-center gap-2 text-[11px] text-slate-600 bg-white/80 border border-slate-200 rounded-xl px-3.5 py-2">
            <Info className="w-4 h-4 text-orange-600 flex-shrink-0" />
            <span>
              <strong>Important:</strong> AI cannot authenticate a family member’s identity. Never enter real family passwords or secret phrases on this website.
            </span>
          </div>
        </motion.div>

        {/* ── Multi-User Family Protection Groups, Invites & Shared History ── */}
        <FamilyGroupPanel />

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* ── Fictional Safe-Word Demonstration (100% Client-Side) ──────── */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-orange-600" />
                <h2 className="text-lg font-black text-slate-900">Safe-Word Demo</h2>
              </div>
              <span className="text-[10px] font-bold uppercase px-2.5 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
                Fictional Demo Only
              </span>
            </div>

            <div className="p-3.5 rounded-2xl bg-amber-50 border border-amber-200 text-xs text-amber-900 space-y-1">
              <p className="font-bold flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" /> Do NOT enter your real family secret
              </p>
              <p>
                This demonstration stays strictly in your browser. It is never stored and never sent to Groq or any server.
              </p>
            </div>

            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between text-xs">
              <span className="text-slate-600 font-medium">Fictional demo phrase:</span>
              <code className="font-mono font-black text-orange-700 bg-orange-50 px-2.5 py-1 rounded-lg border border-orange-200">
                {DEMO_PHRASE}
              </code>
            </div>

            <form onSubmit={handleTestDemoWord} className="space-y-3">
              <input
                type="text"
                value={demoAttempt}
                onChange={(e) => setDemoAttempt(e.target.value)}
                placeholder="Try typing BLUE MANGO 42 or a wrong phrase..."
                className="w-full px-4 py-2.5 rounded-xl border border-slate-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-orange-500"
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-xs font-bold hover:opacity-95 cursor-pointer"
                >
                  Test Demo Phrase
                </button>
                <button
                  type="button"
                  onClick={() => setDemoAttempt(DEMO_PHRASE)}
                  className="px-3 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold cursor-pointer"
                >
                  Try Matching
                </button>
                <button
                  type="button"
                  onClick={() => setDemoAttempt('WRONG PHRASE')}
                  className="px-3 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold cursor-pointer"
                >
                  Try Mismatch
                </button>
              </div>
            </form>

            {demoResult && (
              <div
                className={`p-4 rounded-2xl border text-xs space-y-1.5 ${
                  demoResult.matched
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                    : 'bg-red-50 border-red-200 text-red-900'
                }`}
              >
                <p className="font-black flex items-center gap-1.5">
                  {demoResult.matched ? (
                    <>
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" /> Demo Match (Not Sole Proof)
                    </>
                  ) : (
                    <>
                      <XCircle className="w-4 h-4 text-red-600" /> Demo Mismatch — Do Not Pay
                    </>
                  )}
                </p>
                <p>{demoResult.message}</p>
              </div>
            )}
          </motion.div>

          {/* ── Family Impersonation Scam Checker (Reuses /analyze/text) ──── */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="w-5 h-5 text-red-600" />
                <h2 className="text-lg font-black text-slate-900">Impersonation Checker</h2>
              </div>
              <button
                type="button"
                onClick={() => setMessage(SAMPLE_IMPERSONATION)}
                className="text-[11px] font-bold text-orange-600 hover:underline cursor-pointer"
              >
                Load Fictional Example
              </button>
            </div>
            <p className="text-xs text-slate-600">
              Reuses RAKSHAK’s existing universal classifier & five-perspective Groq engine. Do not paste real family passwords or safe words.
            </p>
            <form onSubmit={handleCheckMessage} className="space-y-3">
              <textarea
                rows={4}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Paste a suspicious family emergency, new-number, detention, or secrecy message..."
                className="w-full px-4 py-3 rounded-xl border border-slate-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-orange-500 resize-none"
              />
              <button
                type="submit"
                disabled={checking}
                className="w-full px-4 py-2.5 rounded-xl bg-gradient-to-r from-orange-600 to-amber-600 text-white text-sm font-bold flex items-center justify-center gap-2 hover:opacity-95 disabled:opacity-60 cursor-pointer"
              >
                {checking ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" /> Checking with 5 Analysts…
                  </>
                ) : (
                  'Check for Family Impersonation'
                )}
              </button>
            </form>
          </motion.div>
        </div>

        {/* ── Impersonation Result + Shareable Sanitized Family Safety Alert ─ */}
        {result && (
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            className="space-y-4"
          >
            {imp?.emergency_warning && (
              <div className="rounded-2xl p-4 bg-red-50 border border-red-300 flex items-start gap-3">
                <AlertTriangle className="w-5 h-5 text-red-600 flex-shrink-0 mt-0.5" />
                <div className="text-xs text-red-900 space-y-1">
                  <p className="font-black text-sm">Emergency Warning — Strong Impersonation Indicators</p>
                  <p>
                    Do NOT transfer money or keep this secret. End the call/chat and call your family member directly on their previously saved phone number.
                  </p>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-2xl p-5 bg-white border border-slate-200 shadow-xs space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-black text-slate-900">Detection Result</h3>
                  <span
                    className={`text-[10px] font-black uppercase px-2.5 py-0.5 rounded-full border ${
                      imp?.impersonation_risk === 'HIGH'
                        ? 'bg-red-50 text-red-700 border-red-200'
                        : imp?.impersonation_risk === 'MEDIUM'
                        ? 'bg-amber-50 text-amber-800 border-amber-200'
                        : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    }`}
                  >
                    {imp?.impersonation_risk || 'LOW'} Impersonation Risk
                  </span>
                </div>
                {uv && (
                  <p className="text-xs text-slate-700">
                    Unified Verdict: <strong>{uv.verdict}</strong> ({uv.confidence}) · Score:{' '}
                    <strong>{uv.risk_score}/100</strong> · Category:{' '}
                    <strong>{(uv.detected_category || 'UNKNOWN').replace(/_/g, ' ')}</strong>
                  </p>
                )}
                {imp?.signals?.length > 0 ? (
                  <ul className="space-y-1.5">
                    {imp.signals.map((s) => (
                      <li key={s.code} className="text-xs text-slate-700 flex items-start gap-2">
                        <span className="mt-1 w-1.5 h-1.5 rounded-full bg-red-500 flex-shrink-0" />
                        <span>{s.label}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500">No strong family-impersonation signals matched.</p>
                )}
                <p className="text-[11px] text-slate-500 italic">{imp?.identity_disclaimer}</p>
                {result.result_id && (
                  <Link
                    to={`/result/${result.result_id}`}
                    state={result}
                    className="inline-flex items-center gap-1.5 text-xs font-bold text-orange-600 hover:underline"
                  >
                    Open Full Trust Passport & 5 Perspectives <ExternalLink className="w-3.5 h-3.5" />
                  </Link>
                )}
              </div>

              {alert && (
                <div className="rounded-2xl p-5 bg-slate-50 border border-slate-200 shadow-xs space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-black text-slate-900">Shareable Family Safety Alert</h3>
                    <button
                      type="button"
                      onClick={() => copySafetyAlert(alert.share_text)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white hover:bg-orange-50 border border-slate-200 text-xs font-bold text-orange-700 cursor-pointer"
                    >
                      {copiedAlert ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedAlert ? 'Copied' : 'Copy Alert'}
                    </button>
                  </div>
                  <pre className="whitespace-pre-wrap text-[11px] font-mono bg-white border border-slate-200 rounded-xl p-3 text-slate-700">
                    {alert.share_text}
                  </pre>
                </div>
              )}
            </div>
          </motion.div>
        )}

        {/* ── Emergency Verification Workflow Checklist ────────────────────── */}
        <div className="rounded-3xl p-6 bg-white border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-600" />
            <h2 className="text-lg font-black text-slate-900">Family Emergency Verification Checklist</h2>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {EMERGENCY_STEPS.map((step, idx) => (
              <label
                key={idx}
                className={`flex items-start gap-3 p-3.5 rounded-2xl border cursor-pointer transition-colors ${
                  checkedSteps[idx]
                    ? 'bg-emerald-50 border-emerald-300 text-emerald-950'
                    : 'bg-slate-50 border-slate-200 text-slate-800 hover:bg-slate-100'
                }`}
              >
                <input
                  type="checkbox"
                  checked={!!checkedSteps[idx]}
                  onChange={() => toggleStep(idx)}
                  className="mt-0.5 accent-emerald-600"
                />
                <span className="text-xs font-medium leading-relaxed">
                  <strong>{idx + 1}.</strong> {step}
                </span>
              </label>
            ))}
          </div>
        </div>

        {/* ── Family Safety Tips ───────────────────────────────────────────── */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {SAFETY_TIPS.map((tip) => (
            <div key={tip.title} className="rounded-2xl p-4 bg-white border border-slate-200 shadow-xs space-y-1.5">
              <h3 className="text-xs font-black text-slate-900">{tip.title}</h3>
              <p className="text-[11px] text-slate-600 leading-relaxed">{tip.detail}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
