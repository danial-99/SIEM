import { useEffect, useState, type FormEvent } from 'react'
import QRCode from 'qrcode'
import { api } from '../api'
import { useAuth } from '../auth'
import { useToast } from '../components/Toast'

export function SettingsPage() {
  const { user } = useAuth()
  return (
    <div className="page">
      <header className="page-head"><h1>Settings</h1><span className="muted">{user?.username} · {user?.role}</span></header>
      <div className="grid-2">
        <MfaCard />
        <PasswordCard />
      </div>
    </div>
  )
}

function MfaCard() {
  const { user, refresh } = useAuth()
  const toast = useToast()
  const [setup, setSetup] = useState<{ secret: string; otpauthUri: string } | null>(null)
  const [qr, setQr] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!setup) return
    QRCode.toDataURL(setup.otpauthUri, { margin: 1, width: 200 }).then(setQr).catch(() => setQr(null))
  }, [setup])

  async function act(fn: () => Promise<void>) {
    setError(null)
    try { await fn() } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }

  async function enable(e: FormEvent) {
    e.preventDefault()
    await act(async () => {
      await api.post('/api/auth/mfa/enable', { code })
      toast('ok', 'MFA enabled. You will be asked for a code at your next login.')
      setSetup(null); setCode('')
      await refresh()
    })
  }

  async function disable(e: FormEvent) {
    e.preventDefault()
    await act(async () => {
      await api.post('/api/auth/mfa/disable', { password, code })
      toast('ok', 'MFA disabled')
      setPassword(''); setCode('')
      await refresh()
    })
  }

  return (
    <div className="card stack">
      <h2>Two-factor authentication (MFA)</h2>
      {user?.mfaEnabled ? (
        <form className="stack" onSubmit={disable}>
          <p className="ok-text">MFA is enabled.</p>
          <p className="muted">To turn it off, enter your password and a current code.</p>
          <label className="field"><span>Password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} required autoComplete="current-password" /></label>
          <label className="field"><span>Code</span><input value={code} onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" required className="code-input" /></label>
          {error && <p className="error">{error}</p>}
          <button className="btn btn-danger">Disable MFA</button>
        </form>
      ) : !setup ? (
        <>
          <p>Protect your login with Google Authenticator or Microsoft Authenticator. Strongly recommended for ADMIN accounts.</p>
          {error && <p className="error">{error}</p>}
          <button className="btn btn-primary" onClick={() => act(async () => setSetup(await api.post('/api/auth/mfa/setup')))}>Set up MFA</button>
        </>
      ) : (
        <form className="stack" onSubmit={enable}>
          <ol className="plain-ol">
            <li>Open the authenticator app on your phone and scan this QR code.</li>
            <li>Enter the 6-digit code shown in the app below.</li>
          </ol>
          {qr && <img src={qr} alt="MFA QR code" width={200} height={200} className="qr" />}
          <details><summary>Can't scan the QR code?</summary><p>Enter this key in the app manually: <code className="mono break">{setup.secret}</code></p></details>
          <label className="field"><span>Code</span><input value={code} onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" required autoFocus className="code-input" /></label>
          {error && <p className="error">{error}</p>}
          <div className="row"><button type="button" className="btn" onClick={() => setSetup(null)}>Cancel</button><button className="btn btn-primary" disabled={code.length !== 6}>Enable</button></div>
        </form>
      )}
    </div>
  )
}

function PasswordCard() {
  const toast = useToast()
  const [form, setForm] = useState({ currentPassword: '', newPassword: '', confirm: '' })
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    if (form.newPassword !== form.confirm) { setError('The new passwords do not match'); return }
    try {
      await api.post('/api/auth/password', { currentPassword: form.currentPassword, newPassword: form.newPassword })
      toast('ok', 'Password changed')
      setForm({ currentPassword: '', newPassword: '', confirm: '' })
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }

  return (
    <form className="card stack" onSubmit={submit}>
      <h2>Change password</h2>
      <label className="field"><span>Current password</span><input type="password" required value={form.currentPassword} onChange={e => setForm({ ...form, currentPassword: e.target.value })} autoComplete="current-password" /></label>
      <label className="field"><span>New password (12+ characters, letters and numbers)</span><input type="password" required minLength={12} value={form.newPassword} onChange={e => setForm({ ...form, newPassword: e.target.value })} autoComplete="new-password" /></label>
      <label className="field"><span>Confirm new password</span><input type="password" required value={form.confirm} onChange={e => setForm({ ...form, confirm: e.target.value })} autoComplete="new-password" /></label>
      {error && <p className="error">{error}</p>}
      <button className="btn btn-primary">Change</button>
    </form>
  )
}
