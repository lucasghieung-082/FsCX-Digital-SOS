import { checkSsrfSafety, RDAP_TIMEOUT_MS } from './ssrf-protection';

export interface RdapResult {
  domain: string;
  registered: boolean;
  creationDate: string | null;
  updatedDate: string | null;
  registrar: string | null;
  domainAgeDays: number | null;
  isNewDomain: boolean;
  status: 'available' | 'unavailable' | 'match' | 'no_match';
  message: string;
  raw: Record<string, unknown> | null;
}

const NEW_DOMAIN_THRESHOLD_DAYS = 180;

function parseRdapDate(dateStr: string | null): Date | null {
  if (!dateStr) return null;
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? null : d;
}

export async function lookupRdap(domain: string): Promise<RdapResult> {
  const ssrf = checkSsrfSafety(domain);
  if (!ssrf.safe) {
    return {
      domain,
      registered: false,
      creationDate: null,
      updatedDate: null,
      registrar: null,
      domainAgeDays: null,
      isNewDomain: false,
      status: 'unavailable',
      message: ssrf.reason || 'Không thể tra cứu RDAP.',
      raw: null,
    };
  }

  const rdapUrl = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), RDAP_TIMEOUT_MS);

  try {
    const res = await fetch(rdapUrl, { signal: controller.signal });
    clearTimeout(timeout);

    if (res.status === 404) {
      return {
        domain,
        registered: false,
        creationDate: null,
        updatedDate: null,
        registrar: null,
        domainAgeDays: null,
        isNewDomain: false,
        status: 'no_match',
        message: 'Không có thông tin đăng ký domain trong RDAP.',
        raw: null,
      };
    }
    if (!res.ok) {
      return {
        domain,
        registered: false,
        creationDate: null,
        updatedDate: null,
        registrar: null,
        domainAgeDays: null,
        isNewDomain: false,
        status: 'unavailable',
        message: `RDAP tra cứu thất bại (${res.status}).`,
        raw: null,
      };
    }

    const data = await res.json();
    const events = Array.isArray(data.events) ? data.events : [];
    let creationDate: string | null = null;
    let updatedDate: string | null = null;
    let registrar: string | null = null;

    for (const evt of events) {
      const action = (evt as any)?.eventAction || '';
      const date = (evt as any)?.eventDate || null;
      if (action === 'registration' && date) creationDate = date;
      if (action === 'last changed' && date) updatedDate = date;
    }

    const entities = Array.isArray(data.entities) ? data.entities : [];
    for (const ent of entities) {
      const roles = Array.isArray((ent as any)?.roles) ? (ent as any).roles : [];
      if (roles.includes('registrar')) {
        registrar = (ent as any)?.vcardArray?.[1]?.find((f: any) => f[0] === 'fn')?.[3] || null;
        break;
      }
    }

    const created = parseRdapDate(creationDate);
    const domainAgeDays = created ? Math.floor((Date.now() - created.getTime()) / 86400000) : null;
    const isNewDomain = domainAgeDays !== null && domainAgeDays < NEW_DOMAIN_THRESHOLD_DAYS;

    return {
      domain,
      registered: true,
      creationDate,
      updatedDate,
      registrar,
      domainAgeDays,
      isNewDomain,
      status: 'match',
      message: domainAgeDays !== null ? `Domain có tuổi ${domainAgeDays} ngày.` : 'Đã tra cứu RDAP, không có thông tin tuổi domain.',
      raw: {
        creationDate,
        updatedDate,
        registrar,
        statuses: Array.isArray(data.status) ? data.status : null,
      },
    };
  } catch (err) {
    clearTimeout(timeout);
    if (err instanceof Error && err.name === 'AbortError') {
      return {
        domain,
        registered: false,
        creationDate: null,
        updatedDate: null,
        registrar: null,
        domainAgeDays: null,
        isNewDomain: false,
        status: 'unavailable',
        message: 'RDAP tra cứu hết thời gian.',
        raw: null,
      };
    }
    return {
      domain,
      registered: false,
      creationDate: null,
      updatedDate: null,
      registrar: null,
      domainAgeDays: null,
      isNewDomain: false,
      status: 'unavailable',
      message: 'RDAP tra cứu lỗi.',
      raw: null,
    };
  }
}
