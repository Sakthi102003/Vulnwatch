import { useEffect, useState } from 'react'
import { Download } from 'lucide-react'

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

async function downloadPdf(scanId: string) {
  const response = await api.get(`/report/${scanId}/pdf`, { responseType: 'blob' })
  const blob = new Blob([response.data], { type: 'application/pdf' })
  const url = window.URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `vulnwatch-report-${scanId}.pdf`
  link.click()
  window.URL.revokeObjectURL(url)
}

export function ReportsPage() {
  const [scans, setScans] = useState<ScanHistoryItem[]>([])

  useEffect(() => {
    void api.get<ScanHistoryItem[]>('/scan/history').then((response) => setScans(response.data))
  }, [])

  return (
    <Card className="border-white/10 bg-white/5 shadow-glass">
      <CardHeader>
        <CardTitle>PDF Reports</CardTitle>
        <CardDescription>Download a report for any completed scan.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {scans.length === 0 ? (
          <p className="text-sm text-slate-400">No scans available for report generation.</p>
        ) : (
          scans.map((scan) => (
            <div key={scan.id} className="flex flex-col gap-3 rounded-2xl border border-white/10 bg-slate-950/50 px-4 py-4 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <p className="text-sm text-white">{scan.target_url}</p>
                <p className="text-xs text-slate-500">{scan.created_at}</p>
              </div>
              <div className="flex items-center gap-3">
                <Badge severity={severityTone(scan.risk_label)}>{scan.risk_label ?? 'Secure'}</Badge>
                <Button variant="secondary" size="sm" onClick={() => void downloadPdf(scan.id)}>
                  <Download className="mr-2 h-4 w-4" /> PDF
                </Button>
              </div>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  )
}
