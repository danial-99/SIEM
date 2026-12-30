import { Navigate, Route, Routes } from 'react-router-dom'
import { useAuth } from './auth'
import { Layout } from './components/Layout'
import { LoginPage } from './pages/LoginPage'
import { DashboardPage } from './pages/DashboardPage'
import { AlertsPage } from './pages/AlertsPage'
import { DevicesPage } from './pages/DevicesPage'
import { BlockedIpsPage } from './pages/BlockedIpsPage'
import { ActionsPage } from './pages/ActionsPage'
import { AuditPage } from './pages/AuditPage'
import { UsersPage } from './pages/UsersPage'
import { SettingsPage } from './pages/SettingsPage'
import { SearchPage } from './pages/SearchPage'
import { EnrollmentPage } from './pages/EnrollmentPage'

export default function App() {
  const { user, loading, can } = useAuth()
  if (loading) return <div className="center-screen muted">Loading…</div>
  if (!user) return <LoginPage />
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        {can('ADMIN', 'ANALYST') && <Route path="search" element={<SearchPage />} />}
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="network" element={<BlockedIpsPage />} />
        <Route path="actions" element={<ActionsPage />} />
        {can('ADMIN') && <Route path="enrollment" element={<EnrollmentPage />} />}
        {can('ADMIN') && <Route path="audit" element={<AuditPage />} />}
        {can('ADMIN') && <Route path="users" element={<UsersPage />} />}
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
