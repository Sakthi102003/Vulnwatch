import { Navigate, Route, Routes } from 'react-router-dom'

import { AppShell } from '@/components/layout/AppShell'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'
import { RegisterPage } from '@/pages/RegisterPage'
import { ReportsPage } from '@/pages/ReportsPage'
import { ScanDetailPage } from '@/pages/ScanDetailPage'
import { ScanPage } from '@/pages/ScanPage'
import { ScansPage } from '@/pages/ScansPage'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/dashboard" replace />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/dashboard" element={<AppShell><DashboardPage /></AppShell>} />
      <Route path="/scan" element={<AppShell><ScanPage /></AppShell>} />
      <Route path="/scans" element={<AppShell><ScansPage /></AppShell>} />
      <Route path="/scans/:scanId" element={<AppShell><ScanDetailPage /></AppShell>} />
      <Route path="/reports" element={<AppShell><ReportsPage /></AppShell>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
