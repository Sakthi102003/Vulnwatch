import { Cell, Pie, PieChart, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid, RadialBarChart, RadialBar, Legend } from 'recharts'

import type { ScanHistoryItem, Severity, VulnerabilityFinding } from '@/lib/types'

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low']
const COLORS = ['#f43f5e', '#fb923c', '#f59e0b', '#34d399']

function getSeverityCounts(findings: VulnerabilityFinding[]) {
  return SEVERITY_ORDER.map((severity) => ({
    name: severity,
    value: findings.filter((finding) => finding.severity === severity).length,
  }))
}

function getScoreBadge(score: number) {
  if (score >= 80) return 'Critical Risk'
  if (score >= 50) return 'High Risk'
  if (score >= 20) return 'Moderate Risk'
  return 'Secure'
}

export function RiskCharts({
  findings,
  latestScan,
}: {
  findings: VulnerabilityFinding[]
  latestScan?: ScanHistoryItem | null
}) {
  const pieData = getSeverityCounts(findings)
  const barData = pieData.map((item) => ({ severity: item.name, count: item.value }))
  const riskScore = latestScan?.risk_score ?? 0
  const gaugeData = [{ name: 'Risk', value: riskScore, fill: riskScore >= 80 ? '#f43f5e' : riskScore >= 50 ? '#fb923c' : riskScore >= 20 ? '#f59e0b' : '#34d399' }]

  return (
    <div className="grid gap-6 xl:grid-cols-3">
      <div className="rounded-3xl border border-white/10 bg-white/5 p-5 backdrop-blur-xl shadow-glass xl:col-span-1">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Severity</p>
            <h3 className="text-lg font-semibold text-white">Distribution</h3>
          </div>
          <span className="rounded-full bg-cyanGlow/10 px-3 py-1 text-xs text-cyanGlow">{findings.length} findings</span>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={62} outerRadius={96} paddingAngle={4}>
                {pieData.map((entry, index) => (
                  <Cell key={entry.name} fill={COLORS[index]} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: '#07111f', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 16 }} />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="rounded-3xl border border-white/10 bg-white/5 p-5 backdrop-blur-xl shadow-glass xl:col-span-1">
        <div className="mb-4">
          <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Risk score</p>
          <h3 className="text-lg font-semibold text-white">{getScoreBadge(riskScore)}</h3>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <RadialBarChart innerRadius="68%" outerRadius="100%" data={gaugeData} startAngle={180} endAngle={0}>
              <RadialBar dataKey="value" cornerRadius={30} background />
              <Tooltip contentStyle={{ background: '#07111f', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 16 }} />
              <Legend iconType="circle" />
            </RadialBarChart>
          </ResponsiveContainer>
        </div>
        <div className="text-center text-4xl font-semibold text-white">{riskScore}</div>
      </div>

      <div className="rounded-3xl border border-white/10 bg-white/5 p-5 backdrop-blur-xl shadow-glass xl:col-span-1">
        <div className="mb-4">
          <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Vulnerability</p>
          <h3 className="text-lg font-semibold text-white">Bar chart</h3>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={barData}>
              <CartesianGrid stroke="rgba(255,255,255,0.08)" vertical={false} />
              <XAxis dataKey="severity" stroke="#94a3b8" />
              <YAxis stroke="#94a3b8" allowDecimals={false} />
              <Tooltip contentStyle={{ background: '#07111f', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 16 }} />
              <Bar dataKey="count" radius={[14, 14, 0, 0]} fill="#38bdf8" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  )
}
