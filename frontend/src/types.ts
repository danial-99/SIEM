export type Role = 'ADMIN' | 'ANALYST' | 'VIEWER'
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type AlertStatus = 'NEW' | 'ACKNOWLEDGED' | 'RESOLVED' | 'FALSE_POSITIVE'
export type DeviceStatus = 'ACTIVE' | 'DISCONNECTED' | 'ISOLATED'
export type DeviceCategory = 'LAPTOP' | 'SERVER' | 'FIREWALL' | 'NETWORK' | 'SIEM'

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
export const ALERT_STATUSES: AlertStatus[] = ['NEW', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE']

export interface User {
  id: number
  username: string
  displayName: string
  role: Role
  mfaEnabled: boolean
  active: boolean
  locked: boolean
  lastLoginAt: string | null
  createdAt: string
}

export interface LoginResponse {
  mfaRequired: boolean
  mfaToken: string | null
  accessToken: string | null
  expiresIn: number
  user: User | null
}

export interface DeviceRef {
  id: number
  hostname: string
  ipAddress: string
  os: string
  status: DeviceStatus
  protectedAsset: boolean
}

export interface Device extends DeviceRef {
  category: DeviceCategory
  collector: string
  agentVersion: string | null
  wazuhAgentId: string | null
  owner: string | null
  location: string | null
  note: string | null
  lastSeen: string
  openAlerts: number
}

export interface Alert {
  id: number
  timestamp: string
  severity: Severity
  ruleId: string
  ruleLevel: number
  title: string
  description: string | null
  source: string
  device: DeviceRef | null
  sourceIp: string | null
  destIp: string | null
  mitreTactic: string | null
  mitreTechnique: string | null
  status: AlertStatus
  assignee: string | null
  notes: string | null
  updatedAt: string | null
}

export interface Page<T> {
  items: T[]
  total: number
  page: number
  size: number
}

export interface Action {
  id: number
  type: 'ISOLATE' | 'UNISOLATE' | 'BLOCK_IP' | 'UNBLOCK_IP' | 'SCAN'
  target: string
  deviceId: number | null
  alertId: number | null
  requestedBy: string
  reason: string
  status: 'PENDING' | 'COMPLETED' | 'FAILED' | 'ROLLED_BACK'
  mode: 'DEMO' | 'LIVE'
  resultMessage: string | null
  createdAt: string
  completedAt: string | null
}

export interface BlockedIp {
  id: number
  ip: string
  reason: string
  blockedBy: string
  enforcedOn: string
  active: boolean
  createdAt: string
  removedAt: string | null
  removedBy: string | null
}

export interface AuditEntry {
  id: number
  timestamp: string
  username: string
  action: string
  details: string | null
  clientIp: string | null
  success: boolean
}

export interface NamedCount { name: string; count: number }

export interface DashboardSummary {
  openBySeverity: Record<Severity, number>
  alertsLast24h: number
  devicesTotal: number
  devicesActive: number
  devicesDisconnected: number
  devicesIsolated: number
  blockedIps: number
  last7Days: { day: string; counts: Record<Severity, number> }[]
  bySource: NamedCount[]
  topDevices: NamedCount[]
  topTactics: NamedCount[]
  recentCritical: Alert[]
}

export interface SystemInfo {
  responseMode: 'DEMO' | 'LIVE'
  demoData: boolean
  protectedIps: string[]
  blockEnforcedOn: string
}

export interface WazuhStatus {
  enabled: boolean
  connected: boolean
  version: string | null
  agentsTotal: number | null
  agentsActive: number | null
  agentsDisconnected: number | null
  error: string | null
}
