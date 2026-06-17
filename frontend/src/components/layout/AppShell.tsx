import { LogOut, Menu, Shield } from 'lucide-react'
import { Link, NavLink } from 'react-router-dom'

import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { useAuth } from '@/context/AuthContext'

const navItems = [
  { to: '/dashboard', label: 'Dashboard' },
  { to: '/scan', label: 'New Scan' },
  { to: '/scans', label: 'Scan History' },
  { to: '/reports', label: 'Reports' },
]

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth()

  return (
    <div className="min-h-screen bg-cyber-grid text-slate-100">
      <div className="flex min-h-screen bg-[radial-gradient(circle_at_top_left,rgba(56,189,248,0.12),transparent_25%),radial-gradient(circle_at_top_right,rgba(16,185,129,0.12),transparent_20%)]">
        <aside className="hidden w-72 flex-col border-r border-white/10 bg-slate-950/70 px-6 py-6 backdrop-blur-xl lg:flex">
          <Link to="/dashboard" className="flex items-center gap-3 text-lg font-semibold text-white">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-cyanGlow/15 text-cyanGlow ring-1 ring-cyanGlow/25">
              <Shield className="h-5 w-5" />
            </div>
            VulnWatch
          </Link>

          <nav className="mt-10 space-y-2">
            {navItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  cn(
                    'flex items-center rounded-2xl px-4 py-3 text-sm transition',
                    isActive ? 'bg-cyanGlow/15 text-cyanGlow ring-1 ring-cyanGlow/20' : 'text-slate-300 hover:bg-white/5 hover:text-white',
                  )
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="mt-auto rounded-3xl border border-white/10 bg-white/5 p-4">
            <p className="text-xs uppercase tracking-[0.3em] text-slate-500">Signed in as</p>
            <p className="mt-2 break-words text-sm text-white">{user?.email}</p>
            <Button variant="secondary" className="mt-4 w-full" onClick={logout}>
              <LogOut className="mr-2 h-4 w-4" /> Logout
            </Button>
          </div>
        </aside>

        <div className="flex flex-1 flex-col">
          <header className="sticky top-0 z-20 border-b border-white/10 bg-slate-950/60 px-4 py-4 backdrop-blur-xl lg:px-8">
            <div className="flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 lg:hidden">
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-cyanGlow/15 text-cyanGlow">
                  <Menu className="h-5 w-5" />
                </div>
                <span className="font-semibold text-white">VulnWatch</span>
              </div>
              <div className="hidden lg:block">
                <p className="text-sm text-slate-400">Cybersecurity monitoring dashboard</p>
                <h1 className="text-2xl font-semibold text-white">VulnWatch</h1>
              </div>
              <div className="flex items-center gap-3">
                <div className="rounded-2xl border border-white/10 bg-white/5 px-4 py-2 text-sm text-slate-200">
                  {user?.email}
                </div>
                <Button variant="secondary" size="sm" onClick={logout} className="lg:hidden">
                  Logout
                </Button>
              </div>
            </div>
          </header>

          <main className="flex-1 px-4 py-6 lg:px-8 lg:py-8">{children}</main>
        </div>
      </div>
    </div>
  )
}
