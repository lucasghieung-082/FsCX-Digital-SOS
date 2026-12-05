import tls from 'tls';
import { checkSsrfSafety, TLS_TIMEOUT_MS } from './ssrf-protection';

export interface TlsResult {
  domain: string;
  hasTls: boolean;
  certificateValid: boolean | null;
  certificateExpired: boolean | null;
  certificateExpiryDate: string | null;
  issuer: string | null;
  subject: string | null;
  daysUntilExpiry: number | null;
  status: 'available' | 'unavailable' | 'no_match';
  message: string;
  checkedAt: string;
}

function parseCertSubject(cert: any): string | null {
  try {
    const subject = cert.subject || {};
    return subject.CN || subject.O || null;
  } catch {
    return null;
  }
}

function parseCertIssuer(cert: any): string | null {
  try {
    const issuer = cert.issuer || {};
    return issuer.CN || issuer.O || null;
  } catch {
    return null;
  }
}

export async function lookupTls(domain: string): Promise<TlsResult> {
  const ssrf = checkSsrfSafety(domain);
  if (!ssrf.safe) {
    return {
      domain,
      hasTls: false,
      certificateValid: null,
      certificateExpired: null,
      certificateExpiryDate: null,
      issuer: null,
      subject: null,
      daysUntilExpiry: null,
      status: 'unavailable',
      message: ssrf.reason || 'Không thể tra cứu TLS.',
      checkedAt: new Date().toISOString(),
    };
  }

  return new Promise((resolve) => {
    const controller = new AbortController();
    const timeout = setTimeout(() => {
      controller.abort();
      resolve({
        domain,
        hasTls: false,
        certificateValid: null,
        certificateExpired: null,
        certificateExpiryDate: null,
        issuer: null,
        subject: null,
        daysUntilExpiry: null,
        status: 'unavailable',
        message: 'TLS tra cứu hết thời gian.',
        checkedAt: new Date().toISOString(),
      });
    }, TLS_TIMEOUT_MS);

    const socket = tls.connect({
      host: domain,
      port: 443,
      servername: domain,
      rejectUnauthorized: false,
      socket: new (require('net').Socket)(),
    });

    socket.on('secureConnect', () => {
      clearTimeout(timeout);
      try {
        const cert = socket.getPeerCertificate();
        const expired = cert.valid_to ? new Date(cert.valid_to) < new Date() : null;
        const valid = cert.valid_from && cert.valid_to
          ? new Date() >= new Date(cert.valid_from) && new Date() <= new Date(cert.valid_to)
          : null;
        const expiryDate = cert.valid_to || null;
        const daysUntilExpiry = expiryDate
          ? Math.floor((new Date(expiryDate).getTime() - Date.now()) / 86400000)
          : null;

        socket.destroy();

        resolve({
          domain,
          hasTls: true,
          certificateValid: valid,
          certificateExpired: expired,
          certificateExpiryDate: expiryDate,
          issuer: parseCertIssuer(cert),
          subject: parseCertSubject(cert),
          daysUntilExpiry,
          status: 'available',
          message: valid === false || expired
            ? 'Chứng chỉ TLS không hợp lệ hoặc đã hết hạn.'
            : 'Chứng chỉ TLS hợp lệ.',
          checkedAt: new Date().toISOString(),
        });
      } catch {
        socket.destroy();
        resolve({
          domain,
          hasTls: true,
          certificateValid: null,
          certificateExpired: null,
          certificateExpiryDate: null,
          issuer: null,
          subject: null,
          daysUntilExpiry: null,
          status: 'unavailable',
          message: 'Không thể đọc chứng chỉ TLS.',
          checkedAt: new Date().toISOString(),
        });
      }
    });

    socket.on('error', () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve({
        domain,
        hasTls: false,
        certificateValid: null,
        certificateExpired: null,
        certificateExpiryDate: null,
        issuer: null,
        subject: null,
        daysUntilExpiry: null,
        status: 'unavailable',
        message: 'Không thể kết nối TLS đến domain.',
        checkedAt: new Date().toISOString(),
      });
    });
  });
}
