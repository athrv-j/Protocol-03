import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api } from '../lib/api'
import TrustPassport from './TrustPassport'

export default function SharedResult() {
  const { id } = useParams()
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.get(`/shared/${encodeURIComponent(id)}`)
      .then(r => { setData(r.data); setLoading(false) })
      .catch(() => setLoading(false))
  }, [id])

  if (loading) return (
    <div className="min-h-screen flex items-center justify-center text-stone-600 bg-[#faf8f5] font-medium">
      Loading shared report…
    </div>
  )
  if (!data) return (
    <div className="min-h-screen flex items-center justify-center text-stone-500 bg-[#faf8f5]">
      Shared report not found or link revoked.
    </div>
  )
  return <TrustPassport sharedData={data} />
}
