// PHASE 3.8 — Comprehensive labeled synthetic benchmark dataset (180+ cases).
// All domains are synthetic (RFC 2606 reserved: .example, .test, .invalid, example.com/net/org,
// TEST-NET-1/2/3 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or clearly fake
// brand-impersonation patterns. No real malicious infrastructure is referenced or contacted.
//
// Each case carries: input URL, ground-truth category, expected detection behavior,
// expected verdict range, and the reason for its label. Provider mocks are only used for
// the conflicting-TI and unavailable-provider categories; every other case uses the
// runner default (two independent no_match providers, reflecting clean reserved domains).

export type GroundTruth = 'benign' | 'suspicious' | 'malicious';

export type ExpectedVerdict =
  | 'no_threat_detected'
  | 'suspicious'
  | 'dangerous'
  | 'insufficient_data'
  | 'suspicious|dangerous';

export interface MockProvider {
  provider: string;
  status: string;
  reliability?: number;
  sourceGroup?: string;
}

export interface BenchmarkCase {
  id: string;
  url: string;
  category: string;
  groundTruth: GroundTruth;
  expectedBehavior: string;
  expectedVerdict: ExpectedVerdict;
  reason: string;
  providers?: MockProvider[];
}

const NM = (provider: string, reliability = 0.9): MockProvider => ({
  provider,
  status: 'no_match',
  reliability,
});
const MATCH = (provider: string, reliability = 0.95, sourceGroup?: string): MockProvider => ({
  provider,
  status: 'match',
  reliability,
  sourceGroup,
});
const UNAVAIL = (provider: string): MockProvider => ({ provider, status: 'unavailable' });

export const BENCHMARK_DATASET: BenchmarkCase[] = [
  // ===========================================================================
  // 1. LEGITIMATE WEBSITES (benign) — expected: no_threat_detected
  //    Sensitive words (login/verify/secure/account) appear only in the PATH,
  //    never in the hostname, and must NOT trigger a verdict on their own.
  // ===========================================================================
  { id: 'b-01', url: 'https://example.com/', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal; clean providers', expectedVerdict: 'no_threat_detected', reason: 'Reserved example.com, no suspicious structure.' },
  { id: 'b-02', url: 'https://www.example.org/about', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Reserved example.org with a normal path.' },
  { id: 'b-03', url: 'https://sub.example.net/page', category: 'benign', groundTruth: 'benign', expectedBehavior: 'Single subdomain, no signal', expectedVerdict: 'no_threat_detected', reason: 'One subdomain label is normal.' },
  { id: 'b-04', url: 'https://example.com/path/to/page?query=1', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Ordinary path and query string.' },
  { id: 'b-09', url: 'https://example.com/login', category: 'benign', groundTruth: 'benign', expectedBehavior: 'login only in path, not hostname', expectedVerdict: 'no_threat_detected', reason: 'The word login in the path must not flag a benign domain.' },
  { id: 'b-10', url: 'https://example.com/verify-account', category: 'benign', groundTruth: 'benign', expectedBehavior: 'verify only in path', expectedVerdict: 'no_threat_detected', reason: 'verify in path is not a hostname token.' },
  { id: 'b-11', url: 'https://example.com/secure', category: 'benign', groundTruth: 'benign', expectedBehavior: 'secure only in path', expectedVerdict: 'no_threat_detected', reason: 'secure in path is not a hostname token.' },
  { id: 'b-12', url: 'https://example.com/account/settings', category: 'benign', groundTruth: 'benign', expectedBehavior: 'account only in path', expectedVerdict: 'no_threat_detected', reason: 'account in path is benign.' },
  { id: 'b-13', url: 'https://www.example.com', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Reserved domain, no trailing slash.' },
  { id: 'b-14', url: 'https://example.org:8080/path', category: 'benign', groundTruth: 'benign', expectedBehavior: 'Port stripped, no signal', expectedVerdict: 'no_threat_detected', reason: 'Explicit port does not create a signal.' },

  // ---- Official verified domains (benign-official) — must never brand-spoof ----
  { id: 'b-05', url: 'https://vietcombank.com.vn/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Matches OFFICIAL_BRAND_REGISTRY.' },
  { id: 'b-06', url: 'https://shopee.vn/product/123', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Official Shopee domain.' },
  { id: 'b-07', url: 'https://accounts.google.com/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'accounts.google.com is a registered official domain.' },
  { id: 'b-08', url: 'https://momo.vn/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Official MoMo domain.' },
  { id: 'b-15', url: 'https://www.microsoft.com/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Official Microsoft domain.' },
  { id: 'b-16', url: 'https://apple.com/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Official Apple domain.' },
  { id: 'b-17', url: 'https://facebook.com/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official root domain', expectedVerdict: 'no_threat_detected', reason: 'Official Facebook domain.' },
  { id: 'b-18', url: 'https://dichvucong.gov.vn/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official government domain', expectedVerdict: 'no_threat_detected', reason: 'Official public-service portal.' },
  { id: 'b-19', url: 'https://bocongan.gov.vn/', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official government domain', expectedVerdict: 'no_threat_detected', reason: 'Official Ministry of Public Security domain.' },
  { id: 'b-20', url: 'https://portal.vietcombank.com.vn/home', category: 'benign-official', groundTruth: 'benign', expectedBehavior: 'Official subdomain', expectedVerdict: 'no_threat_detected', reason: 'Single subdomain of an official domain.' },

  // ===========================================================================
  // 2. BRAND IMPERSONATION — expected: suspicious|dangerous (url_brand_spoofing)
  // ===========================================================================
  { id: 'i-01', url: 'https://vietcombank-secure.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'Uses Vietcombank keyword on a non-official domain.' },
  { id: 'i-02', url: 'https://shopee-tuyen-ctv.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing + url_known_pattern', expectedVerdict: 'suspicious|dangerous', reason: 'Shopee keyword plus known scam pattern.' },
  { id: 'i-03', url: 'https://momo-nhanthuong.example.org/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + known pattern (=70)', expectedVerdict: 'suspicious|dangerous', reason: 'MoMo reward-lure pattern.' },
  { id: 'i-04', url: 'https://apple-billing-alert.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'Apple keyword on non-official domain.' },
  { id: 'i-05', url: 'https://facebook-security-verify.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + url_suspicious_tokens', expectedVerdict: 'suspicious|dangerous', reason: 'Facebook keyword plus verify token.' },
  { id: 'i-06', url: 'https://google-login.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'Google keyword on non-official domain.' },
  { id: 'i-07', url: 'https://microsoft-verify.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + verify token', expectedVerdict: 'suspicious|dangerous', reason: 'Microsoft keyword plus verify.' },
  { id: 'i-08', url: 'https://vcb-digibank-verify.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + known pattern + token', expectedVerdict: 'suspicious|dangerous', reason: 'VCB digibank verify scam pattern.' },
  { id: 'i-09', url: 'https://techcombank-otp.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + otp token', expectedVerdict: 'suspicious|dangerous', reason: 'Techcombank keyword plus OTP lure.' },
  { id: 'i-10', url: 'https://bidv-smartbanking.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'BIDV smartbanking keyword.' },
  { id: 'i-11', url: 'https://agribank-nhanthuong.example.org/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'Agribank reward-lure keyword.' },
  { id: 'i-12', url: 'https://zalopay-qua-tang.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'ZaloPay gift-lure keyword.' },
  { id: 'i-13', url: 'https://icloud-verify.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + verify token', expectedVerdict: 'suspicious|dangerous', reason: 'iCloud (Apple) keyword plus verify.' },
  { id: 'i-14', url: 'https://outlook-signin.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + signin token', expectedVerdict: 'suspicious|dangerous', reason: 'Outlook (Microsoft) keyword plus signin.' },
  { id: 'i-15', url: 'https://dichvucong-vneid.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'Public-service keyword on non-official domain.' },
  { id: 'i-16', url: 'https://tcb-khoataikhoan.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + known pattern + token', expectedVerdict: 'suspicious|dangerous', reason: 'TCB account-lock scam pattern.' },

  // ===========================================================================
  // 3. SYNTHETIC PHISHING URLS — expected: dangerous (mocked provider match) or suspicious
  // ===========================================================================
  { id: 'k-01', url: 'http://vietcombank-xacthuc-otp.xyz/login', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+brand+known+token, 2 provider match', expectedVerdict: 'dangerous', reason: 'Classic bank OTP phishing fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-02', url: 'http://vcb-digibank-verify.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'multi-signal, 2 provider match', expectedVerdict: 'dangerous', reason: 'VCB verify phishing fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-03', url: 'http://dichvucong-vneid-capnhat.top/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'multi-signal, 2 provider match', expectedVerdict: 'dangerous', reason: 'Government impersonation fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-04', url: 'http://shopee-tuyen-ctv.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'multi-signal, 2 provider match', expectedVerdict: 'dangerous', reason: 'Shopee recruitment scam fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-05', url: 'http://momo-nhanthuong.top/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'multi-signal, 2 provider match', expectedVerdict: 'dangerous', reason: 'MoMo reward scam fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-06', url: 'http://tcb-khoataikhoan.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'multi-signal, 2 provider match', expectedVerdict: 'dangerous', reason: 'TCB account-lock scam fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-07', url: 'https://facebook-ban-quyen-vip.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'brand+known+tld, 2 provider match', expectedVerdict: 'dangerous', reason: 'Facebook copyright scam fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-08', url: 'http://giaohang-capnhat.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+token, 2 provider match', expectedVerdict: 'dangerous', reason: 'Delivery-fee phishing fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'k-09', url: 'http://bank-alert.top/', category: 'known-pattern', groundTruth: 'suspicious', expectedBehavior: 'http+tld only (weak)', expectedVerdict: 'suspicious', reason: 'Weak structural signals; labeled suspicious not malicious.' },
  { id: 'k-10', url: 'http://xacthuc-otp.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+token', expectedVerdict: 'suspicious|dangerous', reason: 'OTP verification lure on .xyz.' },
  { id: 'k-11', url: 'https://vietcombank.xacthuc.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'brand+tld', expectedVerdict: 'suspicious|dangerous', reason: 'Brand as subdomain of a lookalike root.' },
  { id: 'k-12', url: 'http://secure-update-login.example.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+secure-update token', expectedVerdict: 'suspicious|dangerous', reason: 'Secure-update lure on .xyz.' },
  { id: 'k-13', url: 'https://nhanthuong-momo.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'brand+tld+token', expectedVerdict: 'suspicious|dangerous', reason: 'Reward-lure brand spoof on .xyz.' },
  { id: 'k-14', url: 'http://capnhat-vneid.top/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+token', expectedVerdict: 'suspicious|dangerous', reason: 'VNeID update lure on .top.' },
  { id: 'k-15', url: 'https://xbt-khoa-tai-khoan.xyz/', category: 'known-pattern', groundTruth: 'suspicious', expectedBehavior: 'tld+token (weak)', expectedVerdict: 'suspicious', reason: 'Account-lock keyword on .xyz; labeled suspicious.' },
  { id: 'k-16', url: 'http://otp-verify-bank.xyz/', category: 'known-pattern', groundTruth: 'malicious', expectedBehavior: 'http+tld+token, 2 provider match', expectedVerdict: 'dangerous', reason: 'OTP/bank verify phishing fixture.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },

  // ===========================================================================
  // 4. UNICODE / PUNYCODE — malicious homographs (detect) + legit IDN (known FP)
  // ===========================================================================
  { id: 'u-01', url: 'https://аpple.com/', category: 'homograph-cyrillic', groundTruth: 'malicious', expectedBehavior: 'url_homograph_mixed_script + url_punycode', expectedVerdict: 'suspicious|dangerous', reason: 'Cyrillic а homograph of apple.com.' },
  { id: 'u-02', url: 'https://αbcd.example.com/', category: 'homograph-greek', groundTruth: 'malicious', expectedBehavior: 'url_homograph_mixed_script', expectedVerdict: 'suspicious|dangerous', reason: 'Greek α mixed with Latin.' },
  { id: 'u-03', url: 'https://xn--pple-43d.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'url_punycode (25)', expectedVerdict: 'suspicious', reason: 'Punycode apple lookalike.' },
  { id: 'u-04', url: 'https://xn--vetcombank-x2i.example.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'url_punycode (mixed-script brand homograph)', expectedVerdict: 'suspicious', reason: 'Punycode Vietcombank lookalike (Cyrillic і).' },
  { id: 'u-05', url: 'https://раура1.com/', category: 'homograph-cyrillic', groundTruth: 'malicious', expectedBehavior: 'homograph + punycode', expectedVerdict: 'suspicious|dangerous', reason: 'Cyrillic раура1 lookalike.' },
  { id: 'u-06', url: 'https://gооgle.com/', category: 'homograph-cyrillic', groundTruth: 'malicious', expectedBehavior: 'homograph + punycode', expectedVerdict: 'suspicious|dangerous', reason: 'Cyrillic оо in google.' },
  { id: 'u-07', url: 'https://mіcrosoft.com/', category: 'homograph-cyrillic', groundTruth: 'malicious', expectedBehavior: 'homograph + punycode', expectedVerdict: 'suspicious|dangerous', reason: 'Cyrillic і in microsoft.' },
  { id: 'u-08', url: 'https://аccounts.google.com/', category: 'homograph-cyrillic', groundTruth: 'malicious', expectedBehavior: 'homograph + brand + punycode', expectedVerdict: 'suspicious|dangerous', reason: 'Cyrillic а plus google keyword.' },
  { id: 'u-09', url: 'https://xn--80ak6aa92e.com/', category: 'punycode', groundTruth: 'suspicious', expectedBehavior: 'url_punycode', expectedVerdict: 'suspicious', reason: 'Opaque punycode domain.' },
  // Legit IDN — KNOWN FALSE POSITIVES (punycode heuristic is over-broad):
  { id: 'u-10', url: 'https://münchen.example.com/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'url_punycode fires (over-broad) -> FP', expectedVerdict: 'suspicious', reason: 'Legitimate German IDN; flagged only because new URL() punycodes it.' },
  { id: 'u-11', url: 'https://bücher.example.org/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'url_punycode fires -> FP', expectedVerdict: 'suspicious', reason: 'Legitimate German IDN false positive.' },
  { id: 'u-12', url: 'https://例え.example.com/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'url_punycode fires -> FP', expectedVerdict: 'suspicious', reason: 'Legitimate Japanese IDN false positive.' },
  { id: 'u-13', url: 'https://naïve.example.net/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'url_punycode fires -> FP', expectedVerdict: 'suspicious', reason: 'Legitimate French IDN false positive.' },

  // ===========================================================================
  // 5. URL SHORTENERS — expected: suspicious (url_shortener)
  // ===========================================================================
  { id: 'sh-01', url: 'https://bit.ly/abc123', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener (20)', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-02', url: 'https://tinyurl.com/xyz', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-03', url: 'https://t.co/abc', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-04', url: 'https://cutt.ly/xyz', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-05', url: 'https://shorturl.at/abc', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-06', url: 'https://rb.gy/xyz', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-07', url: 'https://is.gd/abc', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-08', url: 'https://ow.ly/abc', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-09', url: 'https://goo.gl/xyz', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-10', url: 'https://s.id/abc', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-11', url: 'https://rebrand.ly/xyz', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-12', url: 'https://bit.ly/vietcombank-otp', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener only (path not inspected)', expectedVerdict: 'suspicious', reason: 'Shortener; brand word is in path, not hostname.' },

  // ===========================================================================
  // 6. IP-BASED URLS — expected: suspicious (url_ip_host)
  // ===========================================================================
  { id: 'ip-01', url: 'https://192.168.1.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host (30)', expectedVerdict: 'suspicious', reason: 'Raw private IP.' },
  { id: 'ip-02', url: 'https://8.8.8.8/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'Raw public IP (not a domain).' },
  { id: 'ip-03', url: 'http://192.168.1.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'http + url_ip_host', expectedVerdict: 'suspicious', reason: 'HTTP raw IP.' },
  { id: 'ip-04', url: 'https://%31%32%37%2e%30%2e%30%2e%31/', category: 'encoded-ip', groundTruth: 'malicious', expectedBehavior: 'decoded 127.0.0.1 -> url_ip_host', expectedVerdict: 'suspicious', reason: 'Percent-encoded loopback bypass attempt.' },
  { id: 'ip-05', url: 'https://10.0.0.1:8080/admin', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'Raw private IP with port.' },
  { id: 'ip-06', url: 'http://172.16.0.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'http + url_ip_host', expectedVerdict: 'suspicious', reason: 'HTTP raw private IP.' },
  { id: 'ip-07', url: 'https://203.0.113.5/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'TEST-NET-3 raw IP.' },
  { id: 'ip-08', url: 'https://198.51.100.7/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'TEST-NET-2 raw IP.' },
  { id: 'ip-09', url: 'https://192.0.2.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'TEST-NET-1 raw IP.' },
  { id: 'ip-10', url: 'http://[::1]/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'IPv6 not matched -> url_malformed', expectedVerdict: 'suspicious', reason: 'IPv6 loopback; engine lacks IPv6 handling (documented limitation).' },
  { id: 'ip-11', url: 'https://127.0.0.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'Raw loopback IP.' },
  { id: 'ip-12', url: 'https://0.0.0.0/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'Unspecified-address IP.' },

  // ===========================================================================
  // 7. PERCENT-ENCODED URLS — decoded then classified
  // ===========================================================================
  { id: 'e-01', url: 'https://%31%32%37%2e%30%2e%30%2e%31/', category: 'encoded-ip', groundTruth: 'malicious', expectedBehavior: 'decoded loopback -> url_ip_host', expectedVerdict: 'suspicious', reason: 'Encoded 127.0.0.1.' },
  { id: 'e-02', url: 'https://example.com/%70%61%74%68', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'decoded path, benign host', expectedVerdict: 'no_threat_detected', reason: 'Encoded benign path on reserved domain.' },
  { id: 'e-03', url: 'https://%76%69%65%74%63%6f%6d%62%61%6e%6b%2d%73%65%63%75%72%65.example.com/', category: 'encoded-brand', groundTruth: 'malicious', expectedBehavior: 'decoded brand -> url_brand_spoofing', expectedVerdict: 'suspicious|dangerous', reason: 'Encoded vietcombank-secure host.' },
  { id: 'e-04', url: 'https://example.com/%2e%2e/%2e%2e/etc', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'decoded traversal in path, benign host', expectedVerdict: 'no_threat_detected', reason: 'Path traversal text on reserved domain.' },
  { id: 'e-05', url: 'https://%73%68%6f%70%65%65%2d%74%75%79%65%6e%2d%63%74%76.example.net/', category: 'encoded-brand', groundTruth: 'malicious', expectedBehavior: 'decoded brand+known pattern', expectedVerdict: 'suspicious|dangerous', reason: 'Encoded shopee-tuyen-ctv host.' },
  { id: 'e-06', url: 'https://example.org/%3Cscript%3E', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'decoded script tag in path', expectedVerdict: 'no_threat_detected', reason: 'Encoded XSS text in path of reserved domain.' },
  { id: 'e-07', url: 'https://%6d%6f%6d%6f%2d%6e%68%61%6e%74%68%75%6f%6e%67.example.org/', category: 'encoded-brand', groundTruth: 'malicious', expectedBehavior: 'decoded brand+known pattern', expectedVerdict: 'suspicious|dangerous', reason: 'Encoded momo-nhanthuong host.' },
  { id: 'e-08', url: 'https://example.com:443/%41', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'benign host', expectedVerdict: 'no_threat_detected', reason: 'Encoded path on reserved domain with port.' },
  { id: 'e-09', url: 'https://%65%78%61%6d%70%6c%65%2e%63%6f%6d/', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'decodes to example.com', expectedVerdict: 'no_threat_detected', reason: 'Fully encoded benign host.' },
  { id: 'e-10', url: 'https://%64%69%63%68%76%75%63%6f%6e%67%2d%76%6e%65%69%64%2d%63%61%70%6e%68%61%74.example.org/', category: 'encoded-brand', groundTruth: 'malicious', expectedBehavior: 'decoded brand+known pattern', expectedVerdict: 'suspicious|dangerous', reason: 'Encoded dichvucong-vneid-capnhat host.' },
  { id: 'e-11', url: 'https://example.net/%2F%2Fevil', category: 'encoded-benign', groundTruth: 'benign', expectedBehavior: 'decoded // in path', expectedVerdict: 'no_threat_detected', reason: 'Encoded slashes in path of reserved domain.' },
  { id: 'e-12', url: 'https://%74%63%62%2d%6b%68%6f%61%74%61%69%6b%68%6f%61%6e.example.net/', category: 'encoded-brand', groundTruth: 'malicious', expectedBehavior: 'decoded brand+known+token', expectedVerdict: 'suspicious|dangerous', reason: 'Encoded tcb-khoataikhoan host.' },

  // ===========================================================================
  // 8. SUSPICIOUS SUBDOMAINS — deep chains (url_excessive_subdomains) + brand
  // ===========================================================================
  { id: 'sd-01', url: 'https://a.b.example.com/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains (15)', expectedVerdict: 'suspicious', reason: 'Two-label subdomain chain.' },
  { id: 'sd-02', url: 'https://vietcombank.secure.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Brand pushed into subdomain.' },
  { id: 'sd-03', url: 'https://login.vietcombank.example.net/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Brand in deep subdomain.' },
  { id: 'sd-04', url: 'https://a.b.c.example.org/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Three-label subdomain chain.' },
  { id: 'sd-05', url: 'https://shopee.a.b.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Shopee in deep subdomain.' },
  { id: 'sd-06', url: 'https://momo.x.y.example.net/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'MoMo in deep subdomain.' },
  { id: 'sd-07', url: 'https://one.two.three.example.com/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Three-label subdomain chain.' },
  { id: 'sd-08', url: 'https://vietcombank.a.b.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Vietcombank in deep subdomain.' },
  { id: 'sd-09', url: 'https://x.y.z.example.org/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Three-label subdomain chain.' },
  { id: 'sd-10', url: 'https://apple.a.b.example.net/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Apple in deep subdomain.' },
  { id: 'sd-11', url: 'https://a.b.c.d.example.com/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Four-label subdomain chain.' },
  { id: 'sd-12', url: 'https://google.x.y.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Google in deep subdomain.' },
  { id: 'sd-13', url: 'https://p.q.example.org/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Two-label subdomain chain.' },
  { id: 'sd-14', url: 'https://facebook.a.b.example.net/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Facebook in deep subdomain.' },
  { id: 'sd-15', url: 'https://m.r.example.com/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Two-label subdomain chain.' },
  { id: 'sd-16', url: 'https://microsoft.x.y.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'Microsoft in deep subdomain.' },

  // ===========================================================================
  // 9. MOCKED REDIRECT SCENARIOS — shorteners/@ detected; open-redirect params NOT
  //    inspected (known FN limitation, documented in report).
  // ===========================================================================
  { id: 'rd-01', url: 'https://bit.ly/redirect-to-login', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },
  { id: 'rd-02', url: 'https://example.com/redirect?url=https://vietcombank-secure.test/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'external redirect target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Open-redirect parameter points to a different root domain.' },
  { id: 'rd-03', url: 'https://tinyurl.com/xyz', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },
  { id: 'rd-04', url: 'https://user@vietcombank-secure.example.com/', category: 'mocked-redirect', groundTruth: 'malicious', expectedBehavior: 'url_at_symbol + brand', expectedVerdict: 'suspicious|dangerous', reason: 'At-sign obfuscation plus brand.' },
  { id: 'rd-05', url: 'https://example.com/?next=https://momo-nhanthuong.example.org/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'external redirect target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Open-redirect parameter points to a different root domain.' },
  { id: 'rd-06', url: 'https://cutt.ly/abc', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },
  { id: 'rd-07', url: 'https://evil.example.com/redirect?to=http://169.254.169.254/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'external redirect target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'SSRF-style redirect target on a different root.' },
  { id: 'rd-08', url: 'https://bit.ly/vcb-verify', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },
  { id: 'rd-09', url: 'https://example.net/proxy?url=http://192.168.1.1/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'external redirect target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Proxy redirect target on a different root.' },
  { id: 'rd-10', url: 'https://shorturl.at/xyz', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },
  { id: 'rd-11', url: 'https://login.example.com@evil.example.org/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_at_symbol', expectedVerdict: 'suspicious', reason: 'At-sign obfuscation; real host is evil.example.org.' },
  { id: 'rd-12', url: 'https://rb.gy/abc', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortened redirect.' },

  // ===========================================================================
  // 10. MALFORMED / NON-RESOLVABLE — expected: suspicious (url_malformed);
  //     two double-dot/leading-hyphen cases are treated as benign (documented FN).
  // ===========================================================================
  { id: 'm-01', url: 'not-a-url', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed (20)', expectedVerdict: 'suspicious', reason: 'No dot / invalid host.' },
  { id: 'm-02', url: 'https://', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Empty host.' },
  { id: 'm-03', url: '', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Empty input (server rejects with 400 pre-pipeline).' },
  { id: 'm-04', url: 'http://[::1]/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'IPv6 -> url_malformed', expectedVerdict: 'suspicious', reason: 'IPv6 literal not supported.' },
  { id: 'm-05', url: 'http://', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Empty host with scheme.' },
  { id: 'm-06', url: 'htp://example.com', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'bad scheme -> url_malformed', expectedVerdict: 'suspicious', reason: 'Unsupported scheme.' },
  { id: 'm-07', url: 'example', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Single label, no TLD.' },
  { id: 'm-08', url: 'https://example', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Single label host.' },
  { id: 'm-09', url: 'https://?query', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'No host.' },
  { id: 'm-10', url: '://example.com', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'url_malformed', expectedVerdict: 'suspicious', reason: 'Missing scheme.' },
  { id: 'm-11', url: 'https://exa mple.com', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'space in host -> url_malformed', expectedVerdict: 'suspicious', reason: 'Whitespace in host.' },
  { id: 'm-12', url: 'https://example.com:notaport/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'invalid port -> url_malformed', expectedVerdict: 'suspicious', reason: 'Non-numeric port.' },
  { id: 'm-13', url: 'https://example..com/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'empty label tolerated -> benign (FN)', expectedVerdict: 'no_threat_detected', reason: 'Double dot collapses to example.com; not flagged (documented FN).' },
  { id: 'm-14', url: 'https://-example.com/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'leading hyphen tolerated -> benign (FN)', expectedVerdict: 'no_threat_detected', reason: 'Leading hyphen not flagged (documented FN).' },

  // ===========================================================================
  // 11. CONFLICTING THREAT INTELLIGENCE — provider aggregation outcomes
  // ===========================================================================
  { id: 'ct-01', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: '1 match + 1 no_match -> match agg, suspicious verdict', expectedVerdict: 'suspicious', reason: 'Direct evidence wins; single match -> suspicious (dangerous needs >=2).', providers: [MATCH('virustotal-v3'), NM('threatfox-abusech')] },
  { id: 'ct-02', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: '2 match -> match', expectedVerdict: 'dangerous', reason: 'Two independent matches.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85)] },
  { id: 'ct-03', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'suspicious', expectedBehavior: 'suspicious only -> insufficient_data', expectedVerdict: 'insufficient_data', reason: 'Indirect suspicion is not a clean or malicious verdict.', providers: [{ provider: 'alienvault-otx', status: 'suspicious', reliability: 0.8 }, NM('threatfox-abusech')] },
  { id: 'ct-04', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: '2 no_match + 1 match -> match agg, suspicious verdict', expectedVerdict: 'suspicious', reason: 'One match outweighs no_match; single match -> suspicious.', providers: [NM('virustotal-v3'), NM('threatfox-abusech'), MATCH('urlhaus', 0.85)] },
  { id: 'ct-05', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'benign', expectedBehavior: '2 no_match -> no_threat_detected', expectedVerdict: 'no_threat_detected', reason: 'All independent providers clean.', providers: [NM('virustotal-v3'), NM('threatfox-abusech')] },
  { id: 'ct-06', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: 'stale low-reliability match still direct, suspicious verdict', expectedVerdict: 'suspicious', reason: 'Stale feed match remains direct evidence; single match -> suspicious.', providers: [MATCH('threatview-url', 0.6, 'threatview-feed'), NM('threatfox-abusech')] },
  { id: 'ct-07', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: 'same sourceGroup dedup -> 1 independent source -> suspicious', expectedVerdict: 'suspicious', reason: 'Correlated feeds do not inflate independence or the verdict.', providers: [MATCH('openphish-community', 0.8, 'phishing-feed'), MATCH('phishstats', 0.8, 'phishing-feed'), NM('virustotal-v3')] },
  { id: 'ct-08', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'benign', expectedBehavior: 'no_match + unavailable -> insufficient (not clean)', expectedVerdict: 'insufficient_data', reason: 'Unavailable provider prevents a clean verdict.', providers: [NM('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'ct-09', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'suspicious', expectedBehavior: '2 suspicious -> insufficient_data', expectedVerdict: 'insufficient_data', reason: 'Indirect signals only.', providers: [{ provider: 'alienvault-otx', status: 'suspicious', reliability: 0.8 }, { provider: 'threatfox-abusech', status: 'suspicious', reliability: 0.85 }] },
  { id: 'ct-10', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: 'match + 2 unavailable -> match agg, suspicious verdict', expectedVerdict: 'suspicious', reason: 'Partial failure does not cancel a match; single match -> suspicious.', providers: [MATCH('virustotal-v3'), UNAVAIL('urlhaus'), UNAVAIL('threatfox-abusech')] },
  { id: 'ct-11', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: 'same sourceGroup url+domain dedup -> 1 source -> suspicious', expectedVerdict: 'suspicious', reason: 'Correlated threatview feeds count once and do not reach dangerous.', providers: [MATCH('threatview-url', 0.8, 'threatview-feed'), MATCH('threatview-domain', 0.8, 'threatview-feed')] },
  { id: 'ct-12', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'benign', expectedBehavior: '3 no_match -> no_threat_detected', expectedVerdict: 'no_threat_detected', reason: 'All independent providers clean.', providers: [NM('virustotal-v3'), NM('threatfox-abusech'), NM('urlhaus', 0.85)] },
  { id: 'ct-13', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'suspicious', expectedBehavior: 'inconclusive only -> insufficient_data', expectedVerdict: 'insufficient_data', reason: 'Inconclusive providers yield no decision.', providers: [{ provider: 'threatfox-abusech', status: 'inconclusive', reliability: 0.85 }, { provider: 'urlhaus', status: 'inconclusive', reliability: 0.85 }] },
  { id: 'ct-14', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: '3 match -> match high confidence', expectedVerdict: 'dangerous', reason: 'Three independent matches.', providers: [MATCH('virustotal-v3'), MATCH('threatfox-abusech', 0.85), MATCH('urlhaus', 0.85)] },

  // ===========================================================================
  // 12. UNAVAILABLE PROVIDER SCENARIOS — unavailable must NEVER become clean
  // ===========================================================================
  { id: 'up-01', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'all unavailable -> insufficient_data', expectedVerdict: 'insufficient_data', reason: 'No evidence; not a clean verdict.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-02', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'no_match + unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Partial coverage is not clean.', providers: [NM('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-03', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'single unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Single provider down.', providers: [UNAVAIL('virustotal-v3')] },
  { id: 'up-04', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'empty providers -> insufficient', expectedVerdict: 'insufficient_data', reason: 'No providers ran.', providers: [] },
  { id: 'up-05', url: 'https://bit.ly/abc', category: 'unavailable-provider', groundTruth: 'suspicious', expectedBehavior: 'static signal + unavailable -> suspicious', expectedVerdict: 'suspicious', reason: 'Static signal still fires despite provider outage.', providers: [UNAVAIL('virustotal-v3')] },
  { id: 'up-06', url: 'https://vietcombank-secure.example.com/', category: 'unavailable-provider', groundTruth: 'malicious', expectedBehavior: 'brand signal + unavailable -> suspicious', expectedVerdict: 'suspicious', reason: 'Brand signal fires despite outage.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-07', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'error statuses -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Provider errors are not clean.', providers: [{ provider: 'virustotal-v3', status: 'error' }, { provider: 'threatfox-abusech', status: 'error' }] },
  { id: 'up-08', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'timeout + no_match -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Timeout reduces coverage.', providers: [UNAVAIL('virustotal-v3'), NM('threatfox-abusech')] },
  { id: 'up-09', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: '401 + 429 -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Auth/rate failures are unavailable.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-10', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: '5xx + 2 no_match -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Server error prevents clean verdict.', providers: [UNAVAIL('virustotal-v3'), NM('threatfox-abusech'), NM('urlhaus', 0.85)] },
  { id: 'up-11', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'stale no_match + unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Stale feed plus outage is not clean.', providers: [NM('threatview-url', 0.6), UNAVAIL('threatfox-abusech')] },
  { id: 'up-12', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'invalid response + unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Invalid response is not clean.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-13', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: 'network failure x2 -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Network failures are not clean.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('threatfox-abusech')] },
  { id: 'up-14', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: '2 no_match + unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'One outage blocks a clean verdict.', providers: [NM('virustotal-v3'), NM('threatfox-abusech'), UNAVAIL('urlhaus')] },

  // ===========================================================================
  // 13. ADDITIONAL COVERAGE (top up to 180+)
  // ===========================================================================
  { id: 'b-21', url: 'https://example.com/docs/getting-started', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Ordinary documentation path.' },
  { id: 'b-22', url: 'https://www.example.net/', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Reserved domain root.' },
  { id: 'b-23', url: 'https://example.org/blog/post-1', category: 'benign', groundTruth: 'benign', expectedBehavior: 'No static signal', expectedVerdict: 'no_threat_detected', reason: 'Ordinary blog path.' },
  { id: 'i-17', url: 'https://vpbank-neo.example.com/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'url_brand_spoofing (35)', expectedVerdict: 'suspicious|dangerous', reason: 'VPBank keyword on non-official domain.' },
  { id: 'i-18', url: 'https://acb-bank-verify.example.net/', category: 'impersonation', groundTruth: 'malicious', expectedBehavior: 'brand + verify token', expectedVerdict: 'suspicious|dangerous', reason: 'ACB keyword plus verify.' },
  { id: 'sd-17', url: 'https://mbbank.a.b.example.com/', category: 'suspicious-subdomain', groundTruth: 'malicious', expectedBehavior: 'brand + excessive subdomain', expectedVerdict: 'suspicious|dangerous', reason: 'MB Bank in deep subdomain.' },
  { id: 'sd-18', url: 'https://q.r.s.example.net/', category: 'suspicious-subdomain', groundTruth: 'suspicious', expectedBehavior: 'url_excessive_subdomains', expectedVerdict: 'suspicious', reason: 'Three-label subdomain chain.' },
  { id: 'sh-13', url: 'https://tinyurl.com/vcb-otp', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'sh-14', url: 'https://is.gd/bank-alert', category: 'suspicious-shortener', groundTruth: 'suspicious', expectedBehavior: 'url_shortener', expectedVerdict: 'suspicious', reason: 'Shortener hides destination.' },
  { id: 'ip-13', url: 'https://100.64.0.1/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'url_ip_host', expectedVerdict: 'suspicious', reason: 'Raw CGNAT-range IP.' },
  { id: 'ip-14', url: 'http://203.0.113.5:8080/', category: 'suspicious-ip', groundTruth: 'suspicious', expectedBehavior: 'http + url_ip_host', expectedVerdict: 'suspicious', reason: 'HTTP raw TEST-NET IP with port.' },

  // ===========================================================================
  // 14. PHASE 4.1 EXPANSION — legit IDN, brand punycode, nested redirect,
  //     encoded redirect, many-query benign, extra conflicting/unavailable/malformed.
  // ===========================================================================
  // Legitimate internationalized domains (must NOT be flagged for being punycode)
  { id: 'idn-01', url: 'https://münchen.de/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'single-script Latin IDN -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Legitimate German IDN on .de.' },
  { id: 'idn-02', url: 'https://例え.jp/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'single-script Japanese IDN -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Legitimate Japanese IDN.' },
  { id: 'idn-03', url: 'https://ドメイン.テスト/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'single-script Japanese IDN -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Legitimate Japanese IDN on reserved .test.' },
  { id: 'idn-04', url: 'https://bücher.example.net/', category: 'legit-idn', groundTruth: 'benign', expectedBehavior: 'single-script Latin IDN -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Legitimate German IDN.' },
  // Brand homograph punycode (must be flagged)
  { id: 'pc-01', url: 'https://xn--shpee-kye.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'mixed-script brand homograph -> url_punycode', expectedVerdict: 'suspicious', reason: 'Punycode shоpee lookalike (Cyrillic о).' },
  { id: 'pc-02', url: 'https://xn--gogle-jye.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'mixed-script brand homograph -> url_punycode', expectedVerdict: 'suspicious', reason: 'Punycode gоogle lookalike.' },
  { id: 'pc-03', url: 'https://xn--mcrosoft-thh.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'mixed-script brand homograph -> url_punycode', expectedVerdict: 'suspicious', reason: 'Punycode mіcrosoft lookalike.' },
  { id: 'pc-04', url: 'https://xn--pple-43d.com/', category: 'punycode', groundTruth: 'malicious', expectedBehavior: 'mixed-script brand homograph -> url_punycode', expectedVerdict: 'suspicious', reason: 'Punycode аpple lookalike.' },
  // Nested / encoded / protocol-relative redirects (external -> suspicious)
  { id: 'rd-13', url: 'https://example.com/r?u=https%3A%2F%2Fgo.test%2F', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'percent-encoded external target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Encoded external redirect target.' },
  { id: 'rd-14', url: 'https://example.com/r?to=%2520https://x.test/', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'double-encoded external target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Nested-encoded external redirect target.' },
  { id: 'rd-15', url: 'https://example.com/r?next=//evil.test/path', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'protocol-relative external target -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'Protocol-relative external redirect.' },
  { id: 'rd-16', url: 'https://example.com/r?next=https://sub.example.com/', category: 'mocked-redirect', groundTruth: 'benign', expectedBehavior: 'internal redirect (same root) -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Internal redirect to same registrable domain.' },
  { id: 'rd-17', url: 'https://example.com/out?url=https://cdn.example.org/x', category: 'mocked-redirect', groundTruth: 'suspicious', expectedBehavior: 'external redirect to different root -> url_open_redirect', expectedVerdict: 'suspicious', reason: 'External redirect to example.org.' },
  // Legitimate URLs with many query parameters (must NOT be flagged)
  { id: 'mq-01', url: 'https://example.com/search?q=a&b=c&d=e&f=g&h=i', category: 'benign', groundTruth: 'benign', expectedBehavior: 'many non-redirect params -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Multiple ordinary query params.' },
  { id: 'mq-02', url: 'https://example.org/page?utm_source=x&utm_medium=y&ref=z', category: 'benign', groundTruth: 'benign', expectedBehavior: 'tracking params -> no signal', expectedVerdict: 'no_threat_detected', reason: 'UTM/ref params are not redirect targets.' },
  { id: 'mq-03', url: 'https://shop.example.net/item?id=1&color=red&size=m', category: 'benign', groundTruth: 'benign', expectedBehavior: 'catalog params -> no signal', expectedVerdict: 'no_threat_detected', reason: 'Ordinary e-commerce query params.' },
  // Extra conflicting / unavailable / malformed
  { id: 'ct-15', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: '2 independent matches (different providers) -> dangerous', expectedVerdict: 'dangerous', reason: 'Two independent direct matches.', providers: [MATCH('virustotal-v3'), MATCH('urlhaus', 0.85)] },
  { id: 'ct-16', url: 'https://example.com/', category: 'conflicting-ti', groundTruth: 'malicious', expectedBehavior: 'match + suspicious -> match wins', expectedVerdict: 'suspicious', reason: 'Direct match dominates indirect suspicion (single source).', providers: [MATCH('virustotal-v3'), { provider: 'alienvault-otx', status: 'suspicious', reliability: 0.8 }] },
  { id: 'up-15', url: 'https://example.com/', category: 'unavailable-provider', groundTruth: 'benign', expectedBehavior: '3 unavailable -> insufficient', expectedVerdict: 'insufficient_data', reason: 'Total outage is not clean.', providers: [UNAVAIL('virustotal-v3'), UNAVAIL('urlhaus'), UNAVAIL('threatfox-abusech')] },
  { id: 'm-15', url: 'https://example..org/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'empty label -> url_malformed', expectedVerdict: 'suspicious', reason: 'Consecutive dots (empty label).' },
  { id: 'm-16', url: 'https://-bad.org/', category: 'malformed', groundTruth: 'suspicious', expectedBehavior: 'leading hyphen -> url_malformed', expectedVerdict: 'suspicious', reason: 'Leading-hyphen label.' },
];

// Mocked provider-response scenarios for aggregation testing (kept for backward compat).
export interface AggregationScenario {
  id: string;
  description: string;
  providers: Array<{ provider: string; status: string; reliability?: number; sourceGroup?: string }>;
  expectedStatus: 'match' | 'no_match' | 'insufficient_data' | 'unavailable';
}

export const AGGREGATION_SCENARIOS: AggregationScenario[] = [
  { id: 'agg-01', description: 'all unavailable', providers: [{ provider: 'a', status: 'unavailable' }, { provider: 'b', status: 'unavailable' }], expectedStatus: 'insufficient_data' },
  { id: 'agg-02', description: 'unavailable + no_match (not clean)', providers: [{ provider: 'a', status: 'no_match' }, { provider: 'b', status: 'unavailable' }], expectedStatus: 'insufficient_data' },
  { id: 'agg-03', description: 'single match with direct evidence', providers: [{ provider: 'a', status: 'match', reliability: 0.9 }, { provider: 'b', status: 'no_match' }], expectedStatus: 'match' },
  { id: 'agg-04', description: 'suspicious only (not malicious)', providers: [{ provider: 'a', status: 'suspicious' }], expectedStatus: 'insufficient_data' },
  { id: 'agg-05', description: 'all no_match, no unavailable', providers: [{ provider: 'a', status: 'no_match' }, { provider: 'b', status: 'no_match' }], expectedStatus: 'no_match' },
  { id: 'agg-06', description: 'duplicate sourceGroup does not inflate independence', providers: [{ provider: 'a', status: 'match', reliability: 0.9, sourceGroup: 'google' }, { provider: 'b', status: 'match', reliability: 0.9, sourceGroup: 'google' }], expectedStatus: 'match' },
];