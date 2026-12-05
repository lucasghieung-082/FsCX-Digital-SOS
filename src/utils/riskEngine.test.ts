import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeUrlStructure,
  buildUnifiedRiskReport,
  calculateVerifiableRiskScore,
  detectPersonalSecretInput,
  evaluateMessageHeuristics,
  redactSensitiveData,
} from './riskEngine.ts';

test('detects bank impersonation phishing URL at LEVEL_4_DANGER', () => {
  const result = analyzeUrlStructure('http://vietcombank-xacthuc-otp.xyz/login');
  assert.equal(result.details.isValidUrl, true);
  assert.equal(result.details.protocol, 'http');
  assert.equal(result.details.tld, 'xyz');
  assert.equal(result.details.isOfficialVerifiedDomain, false);

  const signalIds = result.signals.map((s) => s.id);
  assert.ok(signalIds.includes('url_insecure_http'));
  assert.ok(signalIds.includes('url_suspicious_tld'));
  assert.ok(signalIds.includes('url_brand_spoofing'));

  const scoreRes = calculateVerifiableRiskScore(result.signals);
  assert.ok(scoreRes.score >= 70, `Expected danger score >= 70, got ${scoreRes.score}`);
  assert.equal(scoreRes.riskLevel, 'LEVEL_4_DANGER');
});

test('official bank domain returns LEVEL_1_SAFE_RELATIVE (never claims 100% absolute safety)', () => {
  const result = analyzeUrlStructure('https://portal.vietcombank.com.vn/home');
  assert.equal(result.details.isValidUrl, true);
  assert.equal(result.details.rootDomain, 'vietcombank.com.vn');
  assert.equal(result.details.isOfficialVerifiedDomain, true);
  assert.equal(result.details.matchedBrandName, 'Vietcombank');

  const scoreRes = calculateVerifiableRiskScore(result.signals);
  assert.equal(scoreRes.score, 0);
  assert.equal(scoreRes.riskLevel, 'LEVEL_1_SAFE_RELATIVE');

  const report = buildUnifiedRiskReport({
    sourceType: 'link',
    signals: result.signals,
    explanationVi: 'Tên miền khớp danh sách chính thức.',
    explanationEn: 'Matches official domain registry.',
    recommendationsVi: ['Vẫn kiểm tra chứng chỉ HTTPS trên trình duyệt.'],
    recommendationsEn: ['Still verify HTTPS certificate in browser.'],
    urlDetails: result.details,
    analysisEngine: 'Test Engine',
  });
  assert.equal(report.riskLevel, 'LEVEL_1_SAFE_RELATIVE');
  assert.match(report.summaryVi, /Chưa phát hiện dấu hiệu đáng ngờ/);
  assert.ok(report.explainByAgeVi.elementary.length > 10);
});

test('4-level thresholds map LEVEL_2_CAUTION and LEVEL_3_SUSPICIOUS accurately', () => {
  const level2 = calculateVerifiableRiskScore([
    {
      id: 'sig-20',
      visualKind: 'link',
      shortTagVi: 'Link rút gọn',
      shortTagEn: 'Short link',
      titleVi: 'Link rút gọn',
      titleEn: 'Short link',
      severity: 'medium',
      points: 20,
      evidence: 'bit.ly',
      ruleCode: 'URL-SHORT-05',
      explainByAgeVi: { elementary: 'a', middle: 'b', adult: 'c' },
      explainByAgeEn: { elementary: 'a', middle: 'b', adult: 'c' },
    },
  ]);
  assert.equal(level2.riskLevel, 'LEVEL_2_CAUTION');

  const level3 = calculateVerifiableRiskScore([
    {
      id: 'sig-30',
      visualKind: 'secrets',
      shortTagVi: 'Xin OTP',
      shortTagEn: 'OTP',
      titleVi: 'Xin OTP',
      titleEn: 'OTP',
      severity: 'high',
      points: 30,
      evidence: 'OTP',
      ruleCode: 'RULE-CRED-01',
      explainByAgeVi: { elementary: 'a', middle: 'b', adult: 'c' },
      explainByAgeEn: { elementary: 'a', middle: 'b', adult: 'c' },
    },
    {
      id: 'sig-15',
      visualKind: 'urgency',
      shortTagVi: 'Thúc ép',
      shortTagEn: 'Urgent',
      titleVi: 'Thúc ép',
      titleEn: 'Urgent',
      severity: 'medium',
      points: 15,
      evidence: 'khẩn cấp',
      ruleCode: 'RULE-URG-06',
      explainByAgeVi: { elementary: 'a', middle: 'b', adult: 'c' },
      explainByAgeEn: { elementary: 'a', middle: 'b', adult: 'c' },
    },
  ]);
  assert.equal(level3.score, 45);
  assert.equal(level3.riskLevel, 'LEVEL_3_SUSPICIOUS');
});

test('message heuristics compute reproducible score and age-adaptive explanations', () => {
  const sampleSms =
    '[Vietcombank] Tai khoan bi tam khoa trong 2 gio. Vui long nhap ma OTP tai http://vietcombank-xacthuc.xyz/login';
  const heuristics = evaluateMessageHeuristics(sampleSms);
  const { score, riskLevel, breakdown } = calculateVerifiableRiskScore(heuristics.signals);

  assert.equal(riskLevel, 'LEVEL_4_DANGER');
  assert.ok(score >= 70);
  const sum = breakdown.reduce((acc, item) => acc + item.points, 0);
  assert.equal(score, Math.min(100, sum));
  assert.ok(heuristics.signals.every((s) => s.explainByAgeVi.elementary.length > 0));
});

test('detectPersonalSecretInput and redactSensitiveData protect user secrets', () => {
  assert.equal(detectPersonalSecretInput('Ma OTP cua con la 839201'), true);
  assert.equal(detectPersonalSecretInput('Chuc buoi sang vui ve'), false);

  const raw = 'Ma OTP la 839201, STK 19034567891234, email user.test@gmail.com';
  const redacted = redactSensitiveData(raw);
  assert.ok(!redacted.includes('839201'));
  assert.ok(!redacted.includes('19034567891234'));
  assert.ok(!redacted.includes('user.test@gmail.com'));
  assert.ok(redacted.includes('[email-đã-ẩn]'));
});
