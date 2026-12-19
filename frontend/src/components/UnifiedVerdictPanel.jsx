import { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
  AlertOctagon,
  AlertTriangle,
  HelpCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Shield,
  MessageSquareWarning,
  Link2,
  BookOpen,
  Scale,
  ExternalLink,
  Volume2,
  VolumeX,
  Info,
  CheckSquare,
  AlertCircle,
} from 'lucide-react'

const VERDICT_STYLES = {
  SCAM: {
    label: 'SCAM',
    badge: 'bg-red-100 text-red-800 border-red-300',
    card: 'bg-gradient-to-br from-red-50 via-white to-rose-50/40 border-red-300',
    iconBg: 'bg-gradient-to-br from-red-600 to-rose-600 text-white',
    Icon: AlertOctagon,
    accent: 'text-red-700',
  },
  SUSPICIOUS: {
    label: 'SUSPICIOUS',
    badge: 'bg-amber-100 text-amber-900 border-amber-300',
    card: 'bg-gradient-to-br from-amber-50 via-white to-orange-50/40 border-amber-300',
    iconBg: 'bg-gradient-to-br from-amber-500 to-orange-500 text-white',
    Icon: AlertTriangle,
    accent: 'text-amber-800',
  },
  CANT_BE_SURE: {
    label: "CAN'T BE SURE",
    badge: 'bg-slate-200 text-slate-800 border-slate-300',
    card: 'bg-gradient-to-br from-slate-50 via-white to-slate-100/50 border-slate-300',
    iconBg: 'bg-gradient-to-br from-slate-600 to-slate-700 text-white',
    Icon: HelpCircle,
    accent: 'text-slate-700',
  },
  LOOKS_SAFE: {
    label: 'LOOKS SAFE',
    badge: 'bg-emerald-100 text-emerald-900 border-emerald-300',
    card: 'bg-gradient-to-br from-emerald-50 via-white to-teal-50/40 border-emerald-300',
    iconBg: 'bg-gradient-to-br from-emerald-500 to-teal-600 text-white',
    Icon: CheckCircle2,
    accent: 'text-emerald-800',
  },
}

const PERSPECTIVE_CONFIG = [
  { key: 'scam_patterns', title: '1. Scam Pattern Analysis', Icon: Shield },
  { key: 'language_analysis', title: '2. Language & Manipulation Analysis', Icon: MessageSquareWarning },
  { key: 'link_number_check', title: '3. Link & Number Check', Icon: Link2 },
  { key: 'story_plausibility', title: '4. Story Plausibility', Icon: BookOpen },
  { key: 'alternative_view', title: '5. Alternative Explanation', Icon: Scale },
]

function ProvenancePill({ tag }) {
  if (!tag) return null
  const cls =
    tag === 'AUTHORITATIVE_SOURCE'
      ? 'bg-blue-50 text-blue-700 border-blue-200'
      : tag === 'RULE_BASED'
      ? 'bg-purple-50 text-purple-700 border-purple-200'
      : 'bg-slate-100 text-slate-600 border-slate-200'
  return (
    <span className={`inline-block text-[10px] font-bold uppercase px-2 py-0.5 rounded-full border ${cls}`}>
      {tag.replace(/_/g, ' ')}
    </span>
  )
}

function StatusBadge({ status }) {
  if (status === 'SUCCESS' || status === 'RETRIEVED' || status === 'COMPLETE' || status === 'VERIFIED') {
    return (
      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
        {status}
      </span>
    )
  }
  if (status === 'PARTIAL' || status === 'SUSPICIOUS') {
    return (
      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
        {status}
      </span>
    )
  }
  return (
    <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-300">
      {status || 'UNAVAILABLE'}
    </span>
  )
}

function safeExternalUrl(url) {
  if (!url || typeof url !== 'string') return null
  try {
    const parsed = new URL(url)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : null
  } catch {
    return null
  }
}

export default function UnifiedVerdictPanel({
  unifiedVerdict,
  fivePerspectives,
  analysisMetadata,
  trustedSourceEvidence,
  threatIntel,
  onSpeakHindi,
  isSpeaking,
  audioLoading,
}) {
  const [openSections, setOpenSections] = useState({ scam_patterns: true })

  const verdict = unifiedVerdict
  const fp = verdict?.five_perspectives || fivePerspectives || null
  const meta = verdict?.analysis_metadata || analysisMetadata || {}
  const tse = verdict?.trusted_source_evidence || trustedSourceEvidence || null

  if (!verdict && !fp && !tse) return null

  const style = VERDICT_STYLES[verdict?.verdict] || VERDICT_STYLES.CANT_BE_SURE
  const VerdictIcon = style.Icon

  const failedAnalysts = Number(meta?.failed_analysts || 0)
  const tsStatus = tse?.retrieval_status || 'UNAVAILABLE'
  const isIncomplete = failedAnalysts > 0 || (tse && tsStatus !== 'COMPLETE')

  const toggleSection = (key) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  return (
    <div className="space-y-4">
      {/* ── A. Main Unified Verdict Card ───────────────────────────────────── */}
      {verdict && (
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className={`rounded-3xl p-5 sm:p-6 border shadow-sm ${style.card}`}
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <div className={`w-12 h-12 rounded-2xl flex items-center justify-center flex-shrink-0 shadow-sm ${style.iconBg}`}>
                <VerdictIcon className="w-6 h-6" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`text-xs font-black tracking-wider uppercase px-3 py-1 rounded-full border ${style.badge}`}>
                    {style.label}
                  </span>
                  <span className="text-[11px] font-bold uppercase px-2.5 py-0.5 rounded-full bg-white border border-slate-200 text-slate-700">
                    Confidence: {verdict.confidence}
                  </span>
                  <span className="text-[11px] font-bold uppercase px-2.5 py-0.5 rounded-full bg-orange-50 border border-orange-200 text-orange-700">
                    {(verdict.detected_category || 'UNKNOWN').replace(/_/g, ' ')}
                  </span>
                </div>
                <p className="text-sm font-semibold text-slate-900 mt-2">{verdict.short_summary}</p>
                {meta?.execution_mode && (
                  <p className="text-[11px] text-slate-500 mt-1">
                    {meta.execution_mode} analysis · {meta.completed_analysts ?? 0}/5 analysts completed
                    {meta.latency_ms ? ` · ${meta.latency_ms} ms` : ''}
                  </p>
                )}
              </div>
            </div>
            <div className="flex sm:flex-col items-baseline sm:items-end gap-1 flex-shrink-0">
              <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Risk Score</span>
              <span className={`text-2xl font-black ${style.accent}`}>{verdict.risk_score}/100</span>
            </div>
          </div>

          {verdict.primary_reasons?.length > 0 && (
            <ul className="mt-4 pt-3 border-t border-slate-200/70 space-y-1.5">
              {verdict.primary_reasons.map((r, i) => (
                <li key={i} className="text-xs text-slate-700 flex items-start gap-2">
                  <span className="mt-1 w-1.5 h-1.5 rounded-full bg-orange-500 flex-shrink-0" />
                  <span>{r}</span>
                </li>
              ))}
            </ul>
          )}
        </motion.div>
      )}

      {/* ── F. Incomplete Analysis Notice (Never fake success) ─────────────── */}
      {isIncomplete && (
        <div className="rounded-2xl p-4 bg-amber-50 border border-amber-300 flex items-start gap-3">
          <AlertCircle className="w-5 h-5 text-amber-700 flex-shrink-0 mt-0.5" />
          <div className="text-xs text-amber-900 space-y-1">
            <p className="font-bold">Incomplete Analysis Notice</p>
            {failedAnalysts > 0 && (
              <p>
                {failedAnalysts} of 5 analysis perspective(s) were unavailable (
                {(verdict?.evidence_aggregation?.unavailable_analysts || []).join(', ') || 'partial failure'}
                ). Missing results were not fabricated.
              </p>
            )}
            {tse && tsStatus !== 'COMPLETE' && (
              <p>
                Trusted official source retrieval status is <strong>{tsStatus}</strong>. Unavailable pages are clearly marked below.
              </p>
            )}
          </div>
        </div>
      )}

      {/* ── D. Simple Hindi Explanation with Existing TTS Readout ──────────── */}
      {verdict?.explanation_hindi && (
        <div className="rounded-2xl p-5 bg-white border border-orange-200 shadow-xs space-y-3">
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-orange-100 text-orange-700 text-[10px] font-black uppercase">हिंदी</span>
              आसान भाषा में निष्कर्ष
            </h3>
            {onSpeakHindi && (
              <button
                type="button"
                onClick={() => onSpeakHindi(verdict.explanation_hindi, 'hi')}
                disabled={audioLoading}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-orange-50 hover:bg-orange-100 border border-orange-200 text-orange-700 text-xs font-bold transition-colors cursor-pointer disabled:opacity-60"
              >
                {isSpeaking ? <VolumeX className="w-3.5 h-3.5" /> : <Volume2 className="w-3.5 h-3.5" />}
                {audioLoading ? 'Loading…' : isSpeaking ? 'Stop Audio' : 'Listen (सुनें)'}
              </button>
            )}
          </div>
          <p className="text-sm leading-relaxed text-slate-800">{verdict.explanation_hindi}</p>
        </div>
      )}

      {/* ── B. Five Independent Perspectives (Expandable) ──────────────────── */}
      {fp && (
        <div className="rounded-2xl bg-white border border-slate-200 shadow-xs overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900">Five-Perspective Investigation</h3>
            <StatusBadge status={meta?.overall_status || 'COMPLETE'} />
          </div>
          <div className="divide-y divide-slate-200">
            {PERSPECTIVE_CONFIG.map(({ key, title, Icon }) => {
              const sec = fp[key] || { status: 'UNAVAILABLE' }
              const isOpen = !!openSections[key]
              return (
                <div key={key}>
                  <button
                    type="button"
                    onClick={() => toggleSection(key)}
                    className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4 text-orange-600 flex-shrink-0" />
                      <span className="text-xs sm:text-sm font-bold text-slate-800">{title}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={sec.status} />
                      {isOpen ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                    </div>
                  </button>
                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                        className="overflow-hidden"
                      >
                        <div className="px-5 pb-4 pt-1 text-xs text-slate-700 space-y-2.5 bg-slate-50/40">
                          {sec.status !== 'SUCCESS' ? (
                            <p className="text-amber-800 font-medium">
                              This analyst was unavailable{sec.error ? ` (${sec.error})` : ''}. No result was fabricated.
                            </p>
                          ) : key === 'scam_patterns' ? (
                            <>
                              {sec.summary && <p className="text-slate-800 font-medium">{sec.summary}</p>}
                              {(sec.findings || []).length === 0 ? (
                                <p className="text-slate-500">No specific scam pattern findings reported.</p>
                              ) : (
                                sec.findings.map((f, idx) => (
                                  <div key={idx} className="p-3 rounded-xl bg-white border border-slate-200 space-y-1">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-bold text-slate-900">{f.pattern_name}</span>
                                      <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-orange-50 text-orange-700 border border-orange-200">
                                        {f.confidence}
                                      </span>
                                      <ProvenancePill tag={f.provenance} />
                                    </div>
                                    <p>{f.explanation}</p>
                                    {f.evidence && <p className="text-slate-500 italic">Evidence: “{f.evidence}”</p>}
                                  </div>
                                ))
                              )}
                            </>
                          ) : key === 'language_analysis' ? (
                            <>
                              {sec.summary && <p className="text-slate-800 font-medium">{sec.summary}</p>}
                              {(sec.signals || []).length === 0 ? (
                                <p className="text-slate-500">No manipulation signals detected.</p>
                              ) : (
                                sec.signals.map((s, idx) => (
                                  <div key={idx} className="p-3 rounded-xl bg-white border border-slate-200 space-y-1">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-bold text-slate-900">{s.signal_name}</span>
                                      <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200">
                                        {s.confidence}
                                      </span>
                                      <ProvenancePill tag={s.provenance} />
                                    </div>
                                    <p>{s.explanation}</p>
                                    {s.supporting_text && <p className="text-slate-500 italic">Quote: “{s.supporting_text}”</p>}
                                  </div>
                                ))
                              )}
                            </>
                          ) : key === 'link_number_check' ? (
                            <>
                              {sec.summary && <p className="text-slate-800 font-medium">{sec.summary}</p>}
                              {(sec.indicators || []).length === 0 ? (
                                <p className="text-slate-500">No URLs, phone numbers, or payment IDs extracted.</p>
                              ) : (
                                sec.indicators.map((ind, idx) => (
                                  <div key={idx} className="p-3 rounded-xl bg-white border border-slate-200 space-y-1">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-mono font-bold text-slate-900 break-all">{ind.value}</span>
                                      <span className="text-[10px] uppercase font-bold text-slate-500">{ind.indicator_type}</span>
                                      <StatusBadge status={ind.verification_status} />
                                      <ProvenancePill tag={ind.provenance} />
                                    </div>
                                    <p>{ind.explanation}</p>
                                  </div>
                                ))
                              )}
                            </>
                          ) : key === 'story_plausibility' ? (
                            <div className="space-y-2">
                              {sec.assessment && <p className="text-slate-800 font-medium">{sec.assessment}</p>}
                              {sec.contradictions?.length > 0 && (
                                <div>
                                  <p className="font-bold text-slate-900 mb-1">Contradictions:</p>
                                  <ul className="list-disc pl-5 space-y-0.5">
                                    {sec.contradictions.map((c, i) => <li key={i}>{c}</li>)}
                                  </ul>
                                </div>
                              )}
                              {sec.missing_information?.length > 0 && (
                                <div>
                                  <p className="font-bold text-slate-900 mb-1">Missing Context:</p>
                                  <ul className="list-disc pl-5 space-y-0.5">
                                    {sec.missing_information.map((m, i) => <li key={i}>{m}</li>)}
                                  </ul>
                                </div>
                              )}
                            </div>
                          ) : (
                            <div className="space-y-2">
                              {sec.benign_explanation && <p className="text-slate-800 font-medium">{sec.benign_explanation}</p>}
                              {sec.supporting_evidence?.length > 0 && (
                                <div>
                                  <p className="font-bold text-emerald-800 mb-1">Supporting Legitimate Explanation:</p>
                                  <ul className="list-disc pl-5 space-y-0.5">
                                    {sec.supporting_evidence.map((e, i) => <li key={i}>{e}</li>)}
                                  </ul>
                                </div>
                              )}
                              {sec.contradicting_evidence?.length > 0 && (
                                <div>
                                  <p className="font-bold text-red-700 mb-1">Contradicting Evidence:</p>
                                  <ul className="list-disc pl-5 space-y-0.5">
                                    {sec.contradicting_evidence.map((e, i) => <li key={i}>{e}</li>)}
                                  </ul>
                                </div>
                              )}
                              {sec.verification_needed?.length > 0 && (
                                <div>
                                  <p className="font-bold text-slate-900 mb-1">Verification Needed:</p>
                                  <ul className="list-disc pl-5 space-y-0.5">
                                    {sec.verification_needed.map((v, i) => <li key={i}>{v}</li>)}
                                  </ul>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* ── C. Trusted Official Source Evidence ────────────────────────────── */}
      {tse && tse.sources?.length > 0 && (
        <div className="rounded-2xl p-5 bg-white border border-slate-200 shadow-xs space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-slate-900">Trusted Official Sources</h3>
            <StatusBadge status={tse.retrieval_status} />
          </div>
          <p className="text-[11px] text-slate-500">
            Official awareness guidance describes known scam patterns — it is not standalone proof about this specific message.
          </p>
          <div className="space-y-2.5">
            {tse.sources.map((src, idx) => {
              const href = safeExternalUrl(src.source_url)
              return (
                <div key={idx} className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-slate-900">{src.source_name}</span>
                      <StatusBadge status={src.verification_status} />
                      {src.source_type && (
                        <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-white text-slate-600 border border-slate-200">
                          {src.source_type}
                        </span>
                      )}
                      {src.verification_status === 'RETRIEVED' && src.provenance && (
                        <ProvenancePill tag={src.provenance} />
                      )}
                    </div>
                    {href && (
                      <a
                        href={href}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-[11px] font-bold text-orange-600 hover:underline"
                      >
                        Open Official Source <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                  {src.verification_status === 'RETRIEVED' && src.excerpt ? (
                    <p className="text-xs text-slate-700 leading-relaxed">{src.excerpt}</p>
                  ) : (
                    <p className="text-xs text-slate-500">
                      Source currently unavailable{src.error ? ` (${src.error})` : ''}. No content was fabricated.
                    </p>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* ── Phase 5: URL Threat Intelligence & Provider Availability ───────── */}
      {threatIntel && (
        <div className="rounded-2xl p-5 bg-white border border-slate-200 shadow-xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-slate-900">Threat Intelligence & Provider Status</h3>
            <StatusBadge status={threatIntel.overall_status} />
          </div>
          {threatIntel.provider_availability && (
            <div className="flex flex-wrap gap-2">
              {Object.entries(threatIntel.provider_availability).map(([name, st]) => (
                <span
                  key={name}
                  className={`text-[10px] font-bold uppercase px-2.5 py-0.5 rounded-full border ${
                    st === 'CONFIGURED' || st === 'AVAILABLE_LOCAL_SNAPSHOT'
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : 'bg-slate-100 text-slate-600 border-slate-200'
                  }`}
                >
                  {name.replace(/_/g, ' ')}: {st.replace(/_/g, ' ')}
                </span>
              ))}
            </div>
          )}
          {threatIntel.urls?.length > 0 && (
            <div className="space-y-2">
              {threatIntel.urls.map((u, idx) => (
                <div key={idx} className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-slate-900 break-all">{u.normalized_url || u.original_value}</span>
                    <StatusBadge status={u.status} />
                    {u.cached && (
                      <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                        CACHED
                      </span>
                    )}
                  </div>
                  <p className="text-slate-600">{u.explanation}</p>
                </div>
              ))}
            </div>
          )}
          {((threatIntel.phones?.length || 0) > 0 || (threatIntel.upis?.length || 0) > 0) && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {[...(threatIntel.phones || []), ...(threatIntel.upis || [])].map((idItem, idx) => (
                <div key={idx} className="p-2.5 rounded-xl bg-slate-50 border border-slate-200 text-[11px] space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-bold text-slate-900 break-all">{idItem.extracted_value}</span>
                    <StatusBadge status={idItem.verification_status} />
                  </div>
                  <p className="text-slate-500">{idItem.public_info}</p>
                </div>
              ))}
            </div>
          )}
          {threatIntel.disclaimer && (
            <p className="text-[11px] text-slate-500 italic">{threatIntel.disclaimer}</p>
          )}
        </div>
      )}

      {/* ── E. Recommended Actions & Limitations ───────────────────────────── */}
      {verdict && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {verdict.recommended_actions?.length > 0 && (
            <div className="rounded-2xl p-5 bg-white border border-slate-200 shadow-xs space-y-2.5">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <CheckSquare className="w-4 h-4 text-emerald-600" />
                Recommended Safe Actions
              </h3>
              <ul className="space-y-2">
                {verdict.recommended_actions.map((act, i) => (
                  <li key={i} className="text-xs text-slate-700 flex items-start gap-2">
                    <span className="mt-1 w-1.5 h-1.5 rounded-full bg-emerald-500 flex-shrink-0" />
                    <span>{act}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {verdict.limitations?.length > 0 && (
            <div className="rounded-2xl p-5 bg-slate-50 border border-slate-200 shadow-xs space-y-2.5">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Info className="w-4 h-4 text-slate-500" />
                Limitations & Verification Scope
              </h3>
              <ul className="space-y-2">
                {verdict.limitations.map((lim, i) => (
                  <li key={i} className="text-xs text-slate-600 flex items-start gap-2">
                    <span className="mt-1 w-1.5 h-1.5 rounded-full bg-slate-400 flex-shrink-0" />
                    <span>{lim}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
