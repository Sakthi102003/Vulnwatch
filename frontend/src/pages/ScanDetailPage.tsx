import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'

import { api } from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { ScanDetailResponse } from '@/lib/types'

function severityTone(severity: string) {
  if (severity === 'critical') return 'critical'
  if (severity === 'high') return 'high'
  if (severity === 'medium') return 'medium'
  return 'low'
}

export function ScanDetailPage() {
  const { scanId } = useParams()
  const [scan, setScan] = useState<ScanDetailResponse | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let active = true
    let timer: number | undefined

    async function loadScan() {
      if (!scanId) return
      try {
        const { data } = await api.get<ScanDetailResponse>(`/scan/${scanId}`)
        if (!active) return
        setScan(data)
        if (data.status === 'queued' || data.status === 'running') {
          timer = window.setTimeout(loadScan, 2500)
        }
      } finally {
        if (active) setLoading(false)
      }
    }

    void loadScan()

    return () => {
      active = false
      if (timer) {
        window.clearTimeout(timer)
      }
    }
  }, [scanId])

  if (loading) {
    return <div className="rounded-3xl border border-white/10 bg-white/5 p-10 text-slate-300">Loading scan...</div>
  }

  if (!scan) {
    return <div className="rounded-3xl border border-white/10 bg-white/5 p-10 text-slate-300">Scan not found.</div>
  }

  return (
    <div className="space-y-6">
      <Card className="border-white/10 bg-white/5 shadow-glass">
        <CardHeader>
          <CardTitle>Scan Results</CardTitle>
          <CardDescription>{scan.target_url}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-4 md:grid-cols-4">
            <div>
              <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Status</p>
              <p className="mt-2 text-white">{scan.status}</p>
            </div>
            <div>
              <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Progress</p>
              <p className="mt-2 text-white">{scan.progress}%</p>
            </div>
            <div>
              <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Risk Score</p>
              <p className="mt-2 text-white">{scan.risk_score ?? 0}</p>
            </div>
            <div>
              <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Classification</p>
              <p className="mt-2 text-white">{scan.risk_label ?? 'Secure'}</p>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {scan.vulnerabilities.length === 0 ? (
          <Card className="border-white/10 bg-white/5 shadow-glass xl:col-span-3">
            <CardContent className="p-6 text-slate-300">No findings were recorded for this scan.</CardContent>
          </Card>
        ) : (
          scan.vulnerabilities.map((finding) => (
            <Card key={`${finding.name}-${finding.detected_at}`} className="border-white/10 bg-white/5 shadow-glass">
              <CardHeader>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <CardTitle>{finding.name}</CardTitle>
                    <CardDescription>{finding.affected_url}</CardDescription>
                  </div>
                  <Badge severity={severityTone(finding.severity)}>{finding.severity}</Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-sm text-slate-300">
                <p>{finding.description}</p>
                <p><span className="text-slate-500">Recommended Fix:</span> {finding.recommended_fix}</p>
                <p><span className="text-slate-500">Detected:</span> {finding.detected_at}</p>
                {finding.evidence ? <p><span className="text-slate-500">Evidence:</span> {finding.evidence}</p> : null}
              </CardContent>
            </Card>
          ))
        )}
      </div>

      <div className="flex gap-3">
        <Link to="/scan">
          <Button variant="secondary">New Scan</Button>
        </Link>
        <Link to="/reports">
          <Button variant="outline">View Reports</Button>
        </Link>
      </div>
    </div>
  )
}
