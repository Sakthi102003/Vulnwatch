import { Shield } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { useAuth } from '@/context/AuthContext'

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    setLoading(true)
    setError('')
    try {
      await login({ email, password })
      navigate('/dashboard')
    } catch (err: any) {
      setError(err?.response?.data?.detail ?? 'Unable to sign in')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-cyber-grid px-4 py-10 text-white">
      <div className="mx-auto grid max-w-6xl gap-8 lg:grid-cols-[1.2fr_0.8fr] lg:items-center">
        <section className="space-y-6">
          <div className="inline-flex items-center gap-3 rounded-full border border-cyanGlow/20 bg-cyanGlow/10 px-4 py-2 text-sm text-cyanGlow">
            <Shield className="h-4 w-4" />
            VulnWatch Security Operations
          </div>
          <h1 className="max-w-2xl text-5xl font-semibold leading-tight tracking-tight md:text-6xl">
            Web vulnerability scanning with a command-center dashboard.
          </h1>
          <p className="max-w-2xl text-lg leading-8 text-slate-300">
            Track open ports, TLS misconfigurations, missing headers, directory exposure, and injection indicators from one place.
          </p>
        </section>

        <Card className="border-white/10 bg-slate-950/75 shadow-glass">
          <CardHeader>
            <CardTitle>Sign in</CardTitle>
            <CardDescription>Access the VulnWatch dashboard.</CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" onSubmit={handleSubmit}>
              <div className="space-y-2">
                <label className="text-sm text-slate-300">Email</label>
                <Input value={email} onChange={(event) => setEmail(event.target.value)} placeholder="analyst@company.com" type="email" required />
              </div>
              <div className="space-y-2">
                <label className="text-sm text-slate-300">Password</label>
                <Input value={password} onChange={(event) => setPassword(event.target.value)} placeholder="••••••••" type="password" required />
              </div>
              {error ? <p className="text-sm text-danger">{error}</p> : null}
              <Button className="w-full" type="submit" disabled={loading}>
                {loading ? 'Signing in...' : 'Sign in'}
              </Button>
            </form>
            <p className="mt-6 text-center text-sm text-slate-400">
              No account yet?{' '}
              <Link to="/register" className="text-cyanGlow hover:underline">
                Create one
              </Link>
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
