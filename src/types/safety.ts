export type Language = 'vi' | 'en';

export type ThreatStatus = 'unavailable' | 'inconclusive' | 'no_match' | 'match' | 'error' | 'malicious' | 'suspicious';

export interface ThreatLookupResult {
  provider: string;
  status: ThreatStatus;
  message: string;
  details?: Record<string, unknown>;
  checkedAt?: string;
  reliability?: number;
  isDirectEvidence?: boolean;
  feedUpdatedAt?: string | null;
  sourceGroup?: string;
}

export type NavSection =
  | 'home'
  | 'scanner'
  | 'link'
  | 'assistant'
  | 'academy'
  | 'guide'
  | 'history'
  | 'profile';

export type SafetyLevel =
  | 'LEVEL_1_SAFE_RELATIVE'
  | 'LEVEL_2_CAUTION'
  | 'LEVEL_3_SUSPICIOUS'
  | 'LEVEL_4_DANGER';

export type Conclusion = 'dangerous' | 'suspicious' | 'no_threat_detected' | 'insufficient_data';

export type AgeAudience = 'elementary' | 'middle' | 'adult';

export type SignalSeverity = 'high' | 'medium' | 'low';

export type ThreatVisualKind =
  | 'urgency'
  | 'impersonation'
  | 'secrets'
  | 'money'
  | 'link'
  | 'lure'
  | 'app';

export type MessageInputType = 'sms' | 'email' | 'screenshot';

export interface ThreatSignal {
  id: string;
  visualKind: ThreatVisualKind;
  shortTagVi: string;
  shortTagEn: string;
  titleVi: string;
  titleEn: string;
  severity: SignalSeverity;
  points: number;
  evidence: string;
  ruleCode: string;
  explainByAgeVi: Record<AgeAudience, string>;
  explainByAgeEn: Record<AgeAudience, string>;
}

export interface ScoreBreakdownItem {
  id: string;
  labelVi: string;
  labelEn: string;
  points: number;
  severity: SignalSeverity;
}

export interface UrlInspectionDetails {
  originalUrl: string;
  normalizedUrl: string;
  isValidUrl: boolean;
  protocol: string;
  hostname: string;
  subdomain: string;
  rootDomain: string;
  tld: string;
  path: string;
  queryParamsCount: number;
  isOfficialVerifiedDomain: boolean;
  matchedBrandName: string | null;
  lookupSource: string;
  checkedAt: string;
  isSuspiciousTld?: boolean;
  isUrlShortener?: boolean;
  threatIntel?: {
    overallStatus: string;
    directEvidenceCount: number;
    suspiciousCount: number;
    independentSourceCount: number;
    unavailableCount: number;
    noMatchCount: number;
    confidenceScore: number;
    summaryVi: string;
    summaryEn: string;
  };
  domainIntelligence?: {
    domain: string;
    rdap: {
      registered: boolean;
      creationDate: string | null;
      updatedDate: string | null;
      registrar: string | null;
      domainAgeDays: number | null;
      isNewDomain: boolean;
      status: string;
      message: string;
    };
    dns: {
      hasMx: boolean;
      hasSpf: boolean;
      hasDmarc: boolean;
      hasAaaa: boolean;
      resolvedIp: string | null;
      recordCount: number;
      status: string;
      message: string;
    };
    tls: {
      hasTls: boolean;
      certificateValid: boolean | null;
      certificateExpired: boolean | null;
      certificateExpiryDate: string | null;
      issuer: string | null;
      subject: string | null;
      daysUntilExpiry: number | null;
      status: string;
      message: string;
    };
    riskSignals: Array<{
      type: string;
      severity: string;
      labelVi: string;
      labelEn: string;
      points: number;
    }>;
    summaryVi: string;
    summaryEn: string;
  };
}

export interface RiskReport {
  id: string;
  sourceType: 'sms' | 'email' | 'screenshot' | 'link';
  score: number;
  riskLevel: SafetyLevel;
  conclusion?: Conclusion;
  summaryVi: string;
  summaryEn: string;
  signals: ThreatSignal[];
  breakdown: ScoreBreakdownItem[];
  highlightedPhrases: string[];
  explanationVi: string;
  explanationEn: string;
  explainByAgeVi: Record<AgeAudience, string>;
  explainByAgeEn: Record<AgeAudience, string>;
  recommendationsVi: string[];
  recommendationsEn: string[];
  extractedText?: string;
  urlDetails?: UrlInspectionDetails;
  checkedAt: string;
  isDemo: boolean;
  analysisEngine: string;
}

export interface ScanContextSummary {
  reportId: string;
  sourceType: 'sms' | 'email' | 'screenshot' | 'link';
  score: number;
  riskLevel: SafetyLevel;
  redactedPreview: string;
  topSignals: string[];
  explanation: string;
  checkedAt: string;
}

export interface ScanHistoryEntry {
  id: string;
  sourceType: 'sms' | 'email' | 'screenshot' | 'link';
  score: number;
  riskLevel: SafetyLevel;
  redactedPreview: string;
  signalCount: number;
  topSignalsVi: string[];
  topSignalsEn: string[];
  checkedAt: string;
  isDemo: boolean;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  attachedContextLabel?: string;
}

export type UserRole = 'student' | 'parent' | 'teacher' | 'community';

export interface UserProfile {
  displayName: string;
  role: UserRole;
  classOrGroup: string;
  avatarType: 'preset' | 'custom';
  avatarPresetId: string;
  avatarCustomDataUrl?: string;
  ageAudience: AgeAudience;
  largeTextMode: boolean;
  onboardingDismissed: boolean;
  consentSaveHistory: boolean;
  consentSaveRedactedPreview: boolean;
}

export interface ScanStats {
  totalScans: number;
  highRiskCount: number;
}

export interface AcademyProgress {
  xp: number;
  completedLessons: string[];
  quizBestScore: number;
  preCheckScore: number | null;
  postCheckScore: number | null;
  dailyChallengeDoneDate: string | null;
  challengeCompletedIds: string[];
  challengeCorrectIds: string[];
  streakDays: number;
}
