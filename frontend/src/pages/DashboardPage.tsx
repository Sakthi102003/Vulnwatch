import { useEffect, useState } from 'react'
import { Download, Radar, ShieldAlert, ShieldCheck, ShieldX, Timer } from 'lucide-react'
import { Link } from 'react-router-dom'

import { api } from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { RiskCharts } from '@/components/charts/RiskCharts'
import type { DashboardSummary, ScanDetailResponse, ScanHistoryItem, VulnerabilityFinding } from '@/lib/types'

function metricTone(label: string) {
  if (label === 'critical') return 'text-danger'
  if (label === 'high') return 'text-orange-300'
  if (label === 'medium') return 'text-amber-300'
  return 'text-emerald-300'
}

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [latestScan, setLatestScan] = useState<ScanDetailResponse | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let active = true

    async function loadData() {
      try {
        const summaryResponse = await api.get<DashboardSummary>('/scan/summary')
        if (!active) return
        setSummary(summaryResponse.data)

        const latest = summaryResponse.data.recent_scans[0]
        if (latest) {
          const scanResponse = await api.get<ScanDetailResponse>(`/scan/${latest.id}`)
          if (!active) return
          setLatestScan(scanResponse.data)
        }
      } finally {
        if (active) {
          setLoading(false)
        }
      }
    }

    void loadData()
    return () => {
      active = false
    }
  }, [])

  const findings: VulnerabilityFinding[] = latestScan?.vulnerabilities ?? []
  const latestHistory: ScanHistoryItem | null = summary?.recent_scans?.[0] ?? null

  if (loading) {
    return <div className="rounded-3xl border border-white/10 bg-white/5 p-10 text-slate-300">Loading dashboard...</div>
  }

  return (
    <div className="space-y-8">
      <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
        {[
          { label: 'Total Scans', value: summary?.total_scans ?? 0, icon: Radar, tone: 'text-cyanGlow' },
          { label: 'Critical', value: summary?.critical_vulnerabilities ?? 0, icon: ShieldX, tone: 'text-danger' },
          { label: 'High', value: summary?.high_vulnerabilities ?? 0, icon: ShieldAlert, tone: 'text-orange-300' },
          { label: 'Medium', value: summary?.medium_vulnerabilities ?? 0, icon: Timer, tone: 'text-amber-300' },
          { label: 'Low', value: summary?.low_vulnerabilities ?? 0, icon: ShieldCheck, tone: 'text-emerald-300' },
        ].map((metric) => (
          <Card key={metric.label} className="border-white/10 bg-white/5 shadow-glass">
            <CardContent className="flex items-center justify-between p-5">
              <div>
                <p className="text-xs uppercase tracking-[0.3em] text-slate-500">{metric.label}</p>
                <div className={`mt-2 text-3xl font-semibold ${metric.tone}`}>{metric.value}</div>
              </div>
              <metric.icon className={`h-10 w-10 ${metric.tone} opacity-90`} />
            </CardContent>
          </Card>
        ))}
      </section>

      <RiskCharts findings={findings} latestScan={latestHistory} />

      <div className="grid gap-6 xl:grid-cols-[0.95fr_1.05fr]">
        <Card className="border-white/10 bg-white/5 shadow-glass">
          <CardHeader>
            <CardTitle>Quick Actions</CardTitle>
            <CardDescription>Launch a new scan or review the last scan result.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Link to="/scan" className="block">
              <Button className="w-full" variant="primary">
                <Radar className="mr-2 h-4 w-4" /> New Scan
              </Button>
            </Link>
            {latestHistory ? (
              <Link to={`/scans/${latestHistory.id}`} className="block">
                <Button className="w-full" variant="secondary">
                  Open Latest Scan
                </Button>
              </Link>
            ) : null}
          </CardContent>
        </Card>

        <Card className="border-white/10 bg-white/5 shadow-glass">
          <CardHeader>
            <CardTitle>Recent Scan History</CardTitle>
            <CardDescription>Latest activity from the scanner.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {(summary?.recent_scans ?? []).length === 0 ? (
              <p className="text-sm text-slate-400">No scans have been executed yet.</p>
            ) : (
              summary!.recent_scans.map((scan) => (
                <div key={scan.id} className="flex items-center justify-between rounded-2xl border border-white/10 bg-slate-950/50 px-4 py-3">
                  <div>
                    <p className="max-w-[18rem] truncate text-sm text-white">{scan.target_url}</p>
                    <p className="text-xs text-slate-500">{scan.created_at}</p>
                  </div>
                  <div className="flex items-center gap-3">
                    <Badge severity={scan.risk_label?.toLowerCase().includes('critical') ? 'critical' : scan.risk_label?.toLowerCase().includes('high') ? 'high' : scan.risk_label?.toLowerCase().includes('moderate') ? 'medium' : 'low'}>
                      {scan.risk_label ?? 'Secure'}
                    </Badge>
                    <span className="text-sm text-slate-300">{scan.vulnerability_count} findings</span>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      <Card className="border-white/10 bg-white/5 shadow-glass">
        <CardHeader>
          <CardTitle>Latest Scan Snapshot</CardTitle>
          <CardDescription>Target, status, and risk posture for the most recent scan.</CardDescription>
        </CardHeader>
        <CardContent>
          {latestHistory ? (
            <div className="grid gap-4 md:grid-cols-4">
              <div>
                <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Target</p>
                <p className="mt-2 break-all text-sm text-white">{latestHistory.target_url}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Status</p>
                <p className="mt-2 text-sm text-white">{latestHistory.status}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Risk Score</p>
                <p className="mt-2 text-sm text-white">{latestHistory.risk_score ?? 0}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Classification</p>
                <p className={`mt-2 text-sm font-medium ${metricTone(latestHistory.risk_label?.toLowerCase() ?? 'low')}`}>{latestHistory.risk_label ?? 'Secure'}</p>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-400">Run your first scan to populate the dashboard.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
