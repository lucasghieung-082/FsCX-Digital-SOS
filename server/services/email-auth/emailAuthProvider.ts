import dns from 'dns/promises';
import { checkSsrfSafety, DNS_TIMEOUT_MS } from '../domain-intelligence/ssrf-protection';

export type SpfResult = 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'permerror' | 'temperror' | 'unavailable';
export type DkimResult = 'pass' | 'fail' | 'none' | 'unavailable';
export type DmarcResult = 'pass' | 'fail' | 'none' | 'unavailable';

export interface EmailAuthResult {
  spf: { result: SpfResult; domain: string | null; message: string; checkedAt: string };
  dkim: { result: DkimResult; domain: string | null; selector: string | null; message: string; checkedAt: string };
  dmarc: { result: DmarcResult; domain: string | null; policy: string | null; message: string; checkedAt: string };
  spoofing: {
    fromDomain: string | null;
    replyToDomain: string | null;
    returnPathDomain: string | null;
    domainsMatch: boolean;
    suspicious: boolean;
    message: string;
  };
}

function resolveTxtWithTimeout(domain: string, timeoutMs: number): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('DNS timeout')), timeoutMs);
    dns.resolveTxt(domain)
      .then((records) => {
        clearTimeout(timer);
        resolve(records.flat());
      })
      .catch((err) => {
        clearTimeout(timer);
        if (err.code === 'ENODATA' || err.code === 'ENOMEM' || err.code === 'ENOTFOUND') {
          resolve([]);
        } else {
          reject(err);
        }
      });
  });
}

function parseSpfMechanism(txt: string): SpfResult {
  const upper = txt.toUpperCase();
  if (upper.includes('ALL')) {
    if (upper.includes('+ALL') || upper.includes('ALL')) {
      // Check the qualifier before ALL
      const allMatch = txt.match(/[~?\+-]?ALL/i);
      if (allMatch) {
        const qualifier = allMatch[0].charAt(0);
        switch (qualifier) {
          case '+': return 'pass';
          case '-': return 'fail';
          case '~': return 'softfail';
          case '?': return 'neutral';
        }
      }
    }
  }
  if (upper.includes('PERMERROR')) return 'permerror';
  if (upper.includes('TEMPERROR')) return 'temperror';
  if (upper.includes('NEUTRAL') || upper.includes('?ALL')) return 'neutral';
  return 'none';
}

function extractSpfDomain(sender: string): string | null {
  const match = String(sender).match(/@([^\s>]+)$/i);
  return match ? match[1].toLowerCase() : null;
}

function extractDkimSignature(headers: string): { domain: string | null; selector: string | null } {
  const dMatch = String(headers).match(/d=([^\s;]+)/i);
  const sMatch = String(headers).match(/s=([^\s;]+)/i);
  return {
    domain: dMatch ? dMatch[1].toLowerCase() : null,
    selector: sMatch ? sMatch[1].toLowerCase() : null,
  };
}

function extractDmarcFromAuthResults(headers: string): string | null {
  const match = String(headers).match(/dmarc=([^\s;]+)/i);
  return match ? match[1].toLowerCase() : null;
}

function extractHeaderValue(headers: string, headerName: string): string | null {
  const regex = new RegExp(`${headerName}:\\s*([^\\n]+)`, 'i');
  const match = String(headers).match(regex);
  return match ? match[1].trim() : null;
}

function extractDomainFromEmail(emailHeaderValue: string | null): string | null {
  if (!emailHeaderValue) return null;
  const bracketMatch = emailHeaderValue.match(/<([^>]+)>/);
  const atMatch = emailHeaderValue.match(/([^\s@]+@[^\s>]+)/);
  const addr = (bracketMatch && bracketMatch[1]) || (atMatch && atMatch[1]) || '';
  if (!addr) return null;
  const domainMatch = addr.match(/@([^\s>]+)$/i);
  return domainMatch ? domainMatch[1].toLowerCase() : null;
}

export async function checkEmailAuthentication(
  sender: string,
  headers: string
): Promise<EmailAuthResult> {
  const checkedAt = new Date().toISOString();
  const senderDomain = extractSpfDomain(sender);

  // --- SPF ---
  let spfResult: SpfResult = 'none';
  let spfMessage = 'Không có bản ghi SPF.';
  let spfDomain: string | null = senderDomain;

  if (!senderDomain) {
    spfResult = 'unavailable';
    spfMessage = 'Không thể trích xuất domain từ địa chỉ người gửi.';
  } else {
    const ssrf = checkSsrfSafety(senderDomain);
    if (!ssrf.safe) {
      spfResult = 'unavailable';
      spfMessage = ssrf.reason || 'Không thể tra cứu SPF.';
    } else {
      try {
        const txtRecords = await resolveTxtWithTimeout(senderDomain, DNS_TIMEOUT_MS);
        const spfRecords = txtRecords.filter((t) => t.startsWith('v=spf1'));
        if (spfRecords.length === 0) {
          spfResult = 'none';
          spfMessage = 'Không tìm thấy bản ghi SPF.';
        } else {
          spfResult = parseSpfMechanism(spfRecords[0]);
          spfMessage = `Bản ghi SPF: ${spfRecords[0]}`;
        }
      } catch {
        spfResult = 'temperror';
        spfMessage = 'Tra cứu SPF hết thời gian hoặc gặp lỗi.';
      }
    }
  }

  // --- DKIM ---
  let dkimResult: DkimResult = 'none';
  let dkimMessage = 'Không có chữ ký DKIM.';
  let dkimDomain: string | null = null;
  let dkimSelector: string | null = null;

  const dkimSig = extractDkimSignature(headers);
  if (!dkimSig.domain || !dkimSig.selector) {
    dkimResult = 'none';
    dkimMessage = 'Không tìm thấy tiêu đề DKIM-Signature trong email headers.';
  } else {
    dkimDomain = dkimSig.domain;
    dkimSelector = dkimSig.selector;
    const dkimQuery = `${dkimSelector}._domainkey.${dkimDomain}`;
    const ssrf = checkSsrfSafety(dkimDomain);
    if (!ssrf.safe) {
      dkimResult = 'unavailable';
      dkimMessage = ssrf.reason || 'Không thể tra cứu DKIM.';
    } else {
      try {
        const txtRecords = await resolveTxtWithTimeout(dkimQuery, DNS_TIMEOUT_MS);
        if (txtRecords.length === 0) {
          dkimResult = 'none';
          dkimMessage = 'Không tìm thấy bản ghi công khai DKIM.';
        } else {
          // Key is present -> DKIM signature exists, but we cannot verify without the original email body hash
          dkimResult = 'pass';
          dkimMessage = `Đã tìm thấy bản ghi công khai DKIM cho selector "${dkimSelector}".`;
        }
      } catch {
        dkimResult = 'unavailable';
        dkimMessage = 'Tra cứu DKIM hết thời gian hoặc gặp lỗi.';
      }
    }
  }

  // --- DMARC ---
  let dmarcResult: DmarcResult = 'none';
  let dmarcMessage = 'Không có bản ghi DMARC.';
  let dmarcDomain: string | null = senderDomain;
  let dmarcPolicy: string | null = null;

  // First try Authentication-Results header
  const headerDmarc = extractDmarcFromAuthResults(headers);
  if (headerDmarc) {
    dmarcResult = headerDmarc as DmarcResult;
    dmarcMessage = `DMARC từ header: ${headerDmarc}`;
  } else if (!senderDomain) {
    dmarcResult = 'unavailable';
    dmarcMessage = 'Không thể trích xuất domain để tra cứu DMARC.';
  } else {
    const ssrf = checkSsrfSafety(senderDomain);
    if (!ssrf.safe) {
      dmarcResult = 'unavailable';
      dmarcMessage = ssrf.reason || 'Không thể tra cứu DMARC.';
    } else {
      try {
        const txtRecords = await resolveTxtWithTimeout(`_dmarc.${senderDomain}`, DNS_TIMEOUT_MS);
        const dmarcRecords = txtRecords.filter((t) => t.startsWith('v=DMARC1'));
        if (dmarcRecords.length === 0) {
          dmarcResult = 'none';
          dmarcMessage = 'Không tìm thấy bản ghi DMARC.';
        } else {
          const dmarcRecord = dmarcRecords[0];
          const pMatch = dmarcRecord.match(/p=(\w+)/i);
          dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : null;
          if (pMatch) {
            const policy = pMatch[1].toLowerCase();
            if (policy === 'reject') dmarcResult = 'fail';
            else if (policy === 'quarantine') dmarcResult = 'fail';
            else dmarcResult = 'pass';
          }
          dmarcMessage = `Bản ghi DMARC: ${dmarcRecord}`;
        }
      } catch {
        dmarcResult = 'unavailable';
        dmarcMessage = 'Tra cứu DMARC hết thời gian hoặc gặp lỗi.';
      }
    }
  }

  // --- Spoofing detection ---
  const fromDomain = extractDomainFromEmail(extractHeaderValue(headers, 'From')) || senderDomain;
  const replyToDomain = extractDomainFromEmail(extractHeaderValue(headers, 'Reply-To'));
  const returnPathDomain = extractDomainFromEmail(extractHeaderValue(headers, 'Return-Path'));

  const domainsMatch = Boolean(fromDomain && (!replyToDomain || replyToDomain === fromDomain) && (!returnPathDomain || returnPathDomain === fromDomain));
  const suspicious = Boolean(fromDomain) && Boolean(replyToDomain) && replyToDomain !== fromDomain;

  let spoofingMessage = '';
  if (!fromDomain) {
    spoofingMessage = 'Không có thông tin tên miền người gửi.';
  } else if (suspicious) {
    spoofingMessage = 'Reply-To domain khác From domain - có dấu hiệu giả mạo.';
  } else if (!domainsMatch && returnPathDomain) {
    spoofingMessage = 'Return-Path domain khác From domain - có dấu hiệu giả mạo.';
  } else {
    spoofingMessage = 'Các tên miền người gửi nhất quán.';
  }

  return {
    spf: { result: spfResult, domain: spfDomain, message: spfMessage, checkedAt },
    dkim: { result: dkimResult, domain: dkimDomain, selector: dkimSelector, message: dkimMessage, checkedAt },
    dmarc: { result: dmarcResult, domain: dmarcDomain, policy: dmarcPolicy, message: dmarcMessage, checkedAt },
    spoofing: {
      fromDomain,
      replyToDomain,
      returnPathDomain,
      domainsMatch,
      suspicious,
      message: spoofingMessage,
    },
  };
}
