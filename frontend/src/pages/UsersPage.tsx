import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { useData } from '../hooks'
import type { Role, User } from '../types'
import { Modal } from '../components/Modal'
import { useToast } from '../components/Toast'
import { ago, fmtDate } from '../format'

const ROLES: Role[] = ['ADMIN', 'ANALYST', 'VIEWER']
const ROLE_HELP: Record<Role, string> = {
  ADMIN: 'Everything, including Isolate and Block IP',
  ANALYST: 'Handle alerts and run scans',
  VIEWER: 'Read only',
}

export function UsersPage() {
  const { user: me } = useAuth()
  const toast = useToast()
  const { data, error, reload } = useData(() => api.get<User[]>('/api/users'), [])
  const [creating, setCreating] = useState(false)
  const [resetFor, setResetFor] = useState<User | null>(null)
  const [confirmMfa, setConfirmMfa] = useState<User | null>(null)

  async function patch(u: User, body: Partial<Pick<User, 'role' | 'active'>>) {
    try {
      await api.patch(`/api/users/${u.id}`, body)
      toast('ok', `${u.username} updated`)
      reload()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : String(e))
      reload()
    }
  }

  async function resetMfa(u: User) {
    try {
      await api.post(`/api/users/${u.id}/mfa/reset`)
      toast('ok', `MFA reset for ${u.username}`)
      reload()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="page">
      <header className="page-head">
        <h1>Users</h1>
        <button className="btn btn-primary" onClick={() => setCreating(true)}>+ New user</button>
      </header>
      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <table className="table">
          <thead><tr><th>User</th><th>Role</th><th>MFA</th><th>Status</th><th>Last login</th><th /></tr></thead>
          <tbody>
            {data?.map(u => (
              <tr key={u.id}>
                <td><strong>{u.displayName}</strong><br /><small className="muted">{u.username}</small></td>
                <td>
                  <select value={u.role} disabled={u.username === me?.username} aria-label={`Role for ${u.username}`}
                          onChange={e => patch(u, { role: e.target.value as Role })}>
                    {ROLES.map(r => <option key={r} value={r}>{r}</option>)}
                  </select>
                </td>
                <td>{u.mfaEnabled ? <span className="ok-text">On</span> : <span className="error">Off</span>}</td>
                <td>{!u.active ? <span className="badge">Disabled</span> : u.locked ? <span className="badge sev-high">Locked</span> : <span className="ok-text">Active</span>}</td>
                <td title={fmtDate(u.lastLoginAt)}>{ago(u.lastLoginAt)}</td>
                <td className="row wrap end">
                  <button className="btn btn-sm" onClick={() => setResetFor(u)}>Password reset</button>
                  {u.mfaEnabled && <button className="btn btn-sm" onClick={() => setConfirmMfa(u)}>MFA reset</button>}
                  {u.username !== me?.username && (
                    <button className="btn btn-sm" onClick={() => patch(u, { active: !u.active })}>{u.active ? 'Disable' : 'Enable'}</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h2>Roles</h2>
        <ul className="plain">{ROLES.map(r => <li key={r}><strong>{r}</strong>: {ROLE_HELP[r]}</li>)}</ul>
      </div>

      {creating && <CreateUser onClose={() => setCreating(false)} onDone={() => { setCreating(false); reload() }} />}
      {resetFor && <ResetPassword user={resetFor} onClose={() => setResetFor(null)} onDone={() => { setResetFor(null); reload() }} />}
      {confirmMfa && (
        <Modal title={`MFA reset: ${confirmMfa.username}`} onClose={() => setConfirmMfa(null)}>
          <div className="stack">
            <p>MFA for {confirmMfa.username} will be turned off and they will need to set it up again. Use this when a phone is lost.</p>
            <div className="row end">
              <button className="btn" onClick={() => setConfirmMfa(null)}>Cancel</button>
              <button className="btn btn-danger" onClick={() => { resetMfa(confirmMfa); setConfirmMfa(null) }}>Reset MFA</button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  )
}

function CreateUser({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [form, setForm] = useState({ username: '', displayName: '', password: '', role: 'ANALYST' as Role })
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    try {
      await api.post('/api/users', form)
      toast('ok', `${form.username} created`)
      onDone()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }

  return (
    <Modal title="New user" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <label className="field"><span>Username</span><input required value={form.username} onChange={e => setForm({ ...form, username: e.target.value })} autoFocus /></label>
        <label className="field"><span>Name</span><input value={form.displayName} onChange={e => setForm({ ...form, displayName: e.target.value })} /></label>
        <label className="field"><span>Password (12+ characters, letters and numbers)</span>
          <input type="password" required minLength={12} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} autoComplete="new-password" /></label>
        <label className="field"><span>Role</span>
          <select value={form.role} onChange={e => setForm({ ...form, role: e.target.value as Role })}>
            {ROLES.map(r => <option key={r} value={r}>{r}: {ROLE_HELP[r]}</option>)}
          </select></label>
        {error && <p className="error">{error}</p>}
        <div className="row end"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary">Create</button></div>
      </form>
    </Modal>
  )
}

function ResetPassword({ user, onClose, onDone }: { user: User; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  async function submit(e: FormEvent) {
    e.preventDefault()
    try {
      await api.post(`/api/users/${user.id}/password`, { password })
      toast('ok', `Password reset for ${user.username} and account unlocked`)
      onDone()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }
  return (
    <Modal title={`Password reset: ${user.username}`} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <label className="field"><span>New password</span>
          <input type="password" required minLength={12} value={password} onChange={e => setPassword(e.target.value)} autoComplete="new-password" autoFocus /></label>
        {error && <p className="error">{error}</p>}
        <div className="row end"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary">Reset</button></div>
      </form>
    </Modal>
  )
}
