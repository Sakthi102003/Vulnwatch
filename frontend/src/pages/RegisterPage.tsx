import { Shield } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { useAuth } from '@/context/AuthContext'

export function RegisterPage() {
  const { register } = useAuth()
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    if (password !== confirmPassword) {
      setError('Passwords do not match')
      return
    }

    setLoading(true)
    setError('')
    try {
      await register({ email, password, confirmPassword })
      navigate('/dashboard')
    } catch (err: any) {
      setError(err?.response?.data?.detail ?? 'Unable to create account')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-cyber-grid px-4 py-10 text-white">
      <div className="mx-auto grid max-w-6xl gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-center">
        <Card className="order-2 border-white/10 bg-slate-950/75 shadow-glass lg:order-1">
          <CardHeader>
            <CardTitle>Create account</CardTitle>
            <CardDescription>Start managing vulnerability scans securely.</CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" onSubmit={handleSubmit}>
              <div className="space-y-2">
                <label className="text-sm text-slate-300">Email</label>
                <Input value={email} onChange={(event) => setEmail(event.target.value)} placeholder="security@company.com" type="email" required />
              </div>
              <div className="space-y-2">
                <label className="text-sm text-slate-300">Password</label>
                <Input value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Minimum 8 characters" type="password" required />
              </div>
              <div className="space-y-2">
                <label className="text-sm text-slate-300">Confirm password</label>
                <Input value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat password" type="password" required />
              </div>
              {error ? <p className="text-sm text-danger">{error}</p> : null}
              <Button className="w-full" type="submit" disabled={loading}>
                {loading ? 'Creating account...' : 'Create account'}
              </Button>
            </form>
            <p className="mt-6 text-center text-sm text-slate-400">
              Already have an account?{' '}
              <Link to="/login" className="text-cyanGlow hover:underline">
                Sign in
              </Link>
            </p>
          </CardContent>
        </Card>

        <section className="order-1 space-y-6 lg:order-2">
          <div className="inline-flex items-center gap-3 rounded-full border border-cyanGlow/20 bg-cyanGlow/10 px-4 py-2 text-sm text-cyanGlow">
            <Shield className="h-4 w-4" />
            Secure access to VulnWatch
          </div>
          <h1 className="max-w-2xl text-5xl font-semibold leading-tight tracking-tight md:text-6xl">
            Build a security scanning workflow with strong authentication.
          </h1>
          <p className="max-w-2xl text-lg leading-8 text-slate-300">
            Every scan is tied to a user account, protected with JWT access tokens, and stored for historical reporting.
          </p>
        </section>
      </div>
    </div>
  )
}
