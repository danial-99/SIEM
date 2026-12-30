export type Role = 'ADMIN' | 'ANALYST' | 'VIEWER'
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type AlertStatus = 'NEW' | 'ACKNOWLEDGED' | 'RESOLVED' | 'FALSE_POSITIVE'
export type DeviceStatus = 'ACTIVE' | 'DISCONNECTED' | 'ISOLATED' | 'REMOVED' | 'UNMONITORED'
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
  department: string | null
  location: string | null
  note: string | null
  lastSeen: string | null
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
  /** LIVE data: every user must have MFA on (privacy policy). */
  mfaRequired: boolean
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

// ---- search (Splunk-style)
export type SearchValue = string | number | boolean | null | SearchValue[]
export type SearchRow = Record<string, SearchValue>

export interface FieldSummary {
  name: string
  count: number
  distinct: number
  distinctCapped: boolean
  numeric: boolean
  top: { value: string; count: number }[]
}

export interface SearchResponse {
  mode: 'events' | 'results'
  sources: string[]
  earliest: string
  latest: string
  matched: number
  truncated: boolean
  warnings: string[]
  tookMs: number
  spanSeconds: number
  timeline: { time: string; count: number }[]
  fields: FieldSummary[]
  eventCount: number
  offset: number
  events: SearchRow[]
  columns: string[]
  rowCount: number
  rows: SearchRow[]
}

export interface SavedSearch {
  id: number
  name: string
  query: string
  earliest: string | null
  latest: string | null
  owner: string
  shared: boolean
  description: string | null
  createdAt: string
  updatedAt: string | null
  mine: boolean
}

// ---- device enrollment (Wazuh 5 enrollment tokens)
export type EnrollPlatform = 'WINDOWS' | 'MACOS' | 'LINUX_RPM' | 'LINUX_DEB'
export type TokenStatus = 'ACTIVE' | 'USED' | 'EXPIRED' | 'REVOKED'

export interface EnrollmentOptions {
  addresses: string[]
  addressLabels: Record<string, string>
  platforms: EnrollPlatform[]
  groups: Record<string, string>
  agentVersion: string
  wazuhConnected: boolean
}

export interface EnrollmentTokenView {
  tokenId: string
  deviceName: string
  platform: EnrollPlatform | null
  group: string | null
  owner: string | null
  note: string | null
  address: string
  createdBy: string
  createdAt: string | null
  expiresAt: string | null
  maxUses: number
  uses: number
  status: TokenStatus
  managed: boolean
  revokedBy: string | null
  revokedAt: string | null
  revokeReason: string | null
  deviceId: number | null
  deviceStatus: DeviceStatus | null
  agentId: string | null
}
