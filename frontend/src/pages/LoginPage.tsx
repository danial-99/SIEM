import { useState, type FormEvent } from 'react'
import { useAuth } from '../auth'

export function LoginPage() {
  const { login, verifyMfa } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [mfaToken, setMfaToken] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function run(fn: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const onPassword = (e: FormEvent) => {
    e.preventDefault()
    run(async () => {
      const t = await login(username, password)
      setPassword('')
      if (t) setMfaToken(t)
    })
  }

  const onCode = (e: FormEvent) => {
    e.preventDefault()
    run(async () => {
      try {
        await verifyMfa(mfaToken!, code)
      } catch (err) {
        setCode('')
        throw err
      }
    })
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div className="login-brand">
          <svg viewBox="0 0 32 32" width="40" height="40" aria-hidden="true"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="var(--accent)"/><path d="m11 16 3.5 3.5L21 13" stroke="#fff" strokeWidth="2.6" fill="none" strokeLinecap="round" strokeLinejoin="round"/></svg>
          <div>
            <h1>CompanyGuard</h1>
            <p>Security monitoring portal</p>
          </div>
        </div>

        {!mfaToken ? (
          <form onSubmit={onPassword} className="stack">
            <label className="field">
              <span>Username</span>
              <input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" required autoFocus />
            </label>
            <label className="field">
              <span>Password</span>
              <input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required />
            </label>
            {error && <p className="error" role="alert">{error}</p>}
            <button className="btn btn-primary btn-block" disabled={busy}>{busy ? 'Signing in…' : 'Login'}</button>
          </form>
        ) : (
          <form onSubmit={onCode} className="stack">
            <p>Enter the 6-digit code from your authenticator app (Google or Microsoft Authenticator).</p>
            <label className="field">
              <span>MFA code</span>
              <input value={code} onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                     inputMode="numeric" autoComplete="one-time-code" pattern="\d{6}" required autoFocus className="code-input" />
            </label>
            {error && <p className="error" role="alert">{error}</p>}
            <button className="btn btn-primary btn-block" disabled={busy || code.length !== 6}>Verify</button>
            <button type="button" className="btn btn-ghost btn-block" onClick={() => { setMfaToken(null); setCode(''); setError(null) }}>
              Back
            </button>
          </form>
        )}
        <p className="login-foot">Every login and action is recorded in the audit log.</p>
      </div>
    </div>
  )
}
