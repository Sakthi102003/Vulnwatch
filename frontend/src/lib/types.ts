export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface UserPublic {
  id: string
  email: string
  created_at: string
}

export interface AuthResponse {
  access_token: string
  token_type: string
  user: UserPublic
}

export interface VulnerabilityFinding {
  name: string
  description: string
  severity: Severity
  affected_url: string
  recommended_fix: string
  detected_at: string
  evidence?: string | null
}

export interface ScanStartResponse {
  id: string
  status: string
  progress: number
  target_url: string
}

export interface ScanDetailResponse {
  id: string
  user_id: string
  target_url: string
  status: string
  progress: number
  risk_score: number | null
  risk_label: string | null
  vulnerabilities: VulnerabilityFinding[]
  created_at: string
  updated_at: string
}

export interface ScanHistoryItem {
  id: string
  target_url: string
  status: string
  risk_score: number | null
  risk_label: string | null
  vulnerability_count: number
  created_at: string
}

export interface DashboardSummary {
  total_scans: number
  critical_vulnerabilities: number
  high_vulnerabilities: number
  medium_vulnerabilities: number
  low_vulnerabilities: number
  recent_scans: ScanHistoryItem[]
}

export interface LoginPayload {
  email: string
  password: string
}

export interface RegisterPayload extends LoginPayload {
  confirmPassword?: string
}
