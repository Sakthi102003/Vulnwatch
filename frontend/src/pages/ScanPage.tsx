import { useState } from 'react'
import { useNavigate } from 'react-router-dom'

import { api } from '@/api/client'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import type { ScanStartResponse } from '@/lib/types'

export function ScanPage() {
  const [targetUrl, setTargetUrl] = useState('https://example.com')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [progress, setProgress] = useState(0)
  const navigate = useNavigate()

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    setError('')
    setLoading(true)
    setProgress(12)

    try {
      const { data } = await api.post<ScanStartResponse>('/scan/start', { target_url: targetUrl })
      setProgress(35)
      navigate(`/scans/${data.id}`)
    } catch (err: any) {
      setError(err?.response?.data?.detail ?? 'Unable to start scan')
      setProgress(0)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="grid gap-6 xl:grid-cols-[0.95fr_1.05fr]">
      <Card className="border-white/10 bg-white/5 shadow-glass">
        <CardHeader>
          <CardTitle>Launch Security Scan</CardTitle>
          <CardDescription>Validate a website URL and start the vulnerability analysis.</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleSubmit}>
            <div className="space-y-2">
              <label className="text-sm text-slate-300">Website URL</label>
              <Input value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)} placeholder="https://target.example" required />
            </div>
            <div className="rounded-2xl border border-white/10 bg-slate-950/40 p-4">
              <div className="mb-2 flex items-center justify-between text-xs text-slate-500">
                <span>Scan Progress</span>
                <span>{progress}%</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                <div className="h-full rounded-full bg-cyanGlow transition-all duration-300" style={{ width: `${progress}%` }} />
              </div>
            </div>
            {error ? <p className="text-sm text-danger">{error}</p> : null}
            <Button type="submit" className="w-full" disabled={loading}>
              {loading ? 'Launching scan...' : 'Start Scan'}
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card className="border-white/10 bg-white/5 shadow-glass">
        <CardHeader>
          <CardTitle>Scan Notes</CardTitle>
          <CardDescription>What VulnWatch checks during a scan.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm text-slate-300">
          <p>• Open ports and exposed services</p>
          <p>• TLS certificate and SSL Labs posture</p>
          <p>• Missing security headers and clickjacking protection</p>
          <p>• Directory listing, reflected XSS, and SQL injection indicators</p>
          <p>• Server information disclosure</p>
          <p className="text-slate-500">All checks use safe heuristics and optional integrations when enabled in the backend environment.</p>
        </CardContent>
      </Card>
    </div>
  )
}
