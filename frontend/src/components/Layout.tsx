import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '../auth'
import { api } from '../api'
import { useData } from '../hooks'
import type { SystemInfo } from '../types'

type NavItem = { to: string; label: string; icon: string; end?: boolean }
const NAV: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: '▦', end: true },
  { to: '/alerts', label: 'Alerts', icon: '⚠' },
  { to: '/devices', label: 'Devices', icon: '🖥' },
  { to: '/network', label: 'Blocked IPs', icon: '⛔' },
  { to: '/actions', label: 'Response actions', icon: '⚡' },
]
const ADMIN_NAV: NavItem[] = [
  { to: '/audit', label: 'Audit log', icon: '📜' },
  { to: '/users', label: 'Users', icon: '👥' },
]

export function Layout() {
  const { user, logout, can } = useAuth()
  const { data: system } = useData(() => api.get<SystemInfo>('/api/system'), [])
  const items = can('ADMIN') ? [...NAV, ...ADMIN_NAV] : NAV

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="currentColor"/><path d="m11 16 3.5 3.5L21 13" stroke="var(--sidebar)" strokeWidth="2.6" fill="none" strokeLinecap="round" strokeLinejoin="round"/></svg>
          <div>
            <strong>CompanyGuard</strong>
            <small>SIEM portal</small>
          </div>
        </div>
        <nav>
          {items.map(i => (
            <NavLink key={i.to} to={i.to} end={i.end} className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
              <span className="nav-icon" aria-hidden="true">{i.icon}</span>{i.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <NavLink to="/settings" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <span className="nav-icon" aria-hidden="true">⚙</span>Settings
          </NavLink>
          <div className="me">
            <div>
              <strong>{user?.displayName}</strong>
              <small>{user?.username} · {user?.role}</small>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={logout}>Logout</button>
          </div>
        </div>
      </aside>
      <main className="content">
        {system?.responseMode === 'DEMO' && (
          <div className="mode-banner">
            <strong>DEMO MODE</strong> — Isolate, Block IP and Scan are only simulated.
            {system.demoData && ' The data is demo data too (Wazuh is not connected yet).'}
          </div>
        )}
        {user && !user.mfaEnabled && (
          <div className="mfa-nag">MFA is off. <NavLink to="/settings">Turn it on in Settings</NavLink>.</div>
        )}
        <Outlet />
      </main>
    </div>
  )
}
