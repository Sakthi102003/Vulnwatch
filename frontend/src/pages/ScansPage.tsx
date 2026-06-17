import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'

import { api } from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { ScanHistoryItem } from '@/lib/types'

function severityTone(label: string | null) {
  const value = label?.toLowerCase() ?? 'secure'
  if (value.includes('critical')) return 'critical'
  if (value.includes('high')) return 'high'
  if (value.includes('moderate')) return 'medium'
  return 'low'
}

export function ScansPage() {
  const [scans, setScans] = useState<ScanHistoryItem[]>([])

  useEffect(() => {
    void api.get<ScanHistoryItem[]>('/scan/history').then((response) => setScans(response.data))
  }, [])

  return (
    <Card className="border-white/10 bg-white/5 shadow-glass">
      <CardHeader>
        <CardTitle>Scan History</CardTitle>
        <CardDescription>Review previously executed scans and open detailed results.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {scans.length === 0 ? (
          <p className="text-sm text-slate-400">No scan history yet.</p>
        ) : (
          scans.map((scan) => (
            <div key={scan.id} className="flex flex-col gap-3 rounded-2xl border border-white/10 bg-slate-950/50 px-4 py-4 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <p className="text-sm text-white">{scan.target_url}</p>
                <p className="text-xs text-slate-500">{scan.created_at}</p>
              </div>
              <div className="flex items-center gap-3">
                <Badge severity={severityTone(scan.risk_label)}>{scan.risk_label ?? 'Secure'}</Badge>
                <span className="text-sm text-slate-300">{scan.vulnerability_count} findings</span>
                <Link to={`/scans/${scan.id}`}>
                  <Button variant="secondary" size="sm">View</Button>
                </Link>
              </div>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  )
}
