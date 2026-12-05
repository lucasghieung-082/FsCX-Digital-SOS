import { useState } from 'react';
import { Check, Code2, Copy, ExternalLink, Layers, Sparkles } from 'lucide-react';
import type { Language } from '../types/safety';

interface EmbedGuidePanelProps {
  lang: Language;
  onOpenEmbedPreview?: () => void;
}

type IntegrationMethod = 'script' | 'iframe' | 'api';
type EmbedDefaultTab = 'scanner' | 'link' | 'assistant';

export function EmbedGuidePanel({
  lang,
  onOpenEmbedPreview,
}: EmbedGuidePanelProps) {
  const [method, setMethod] = useState<IntegrationMethod>('script');
  const [defaultTab, setDefaultTab] = useState<EmbedDefaultTab>('scanner');
  const [iframeHeight, setIframeHeight] = useState<'580' | '680' | '780'>('680');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const origin =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://ais-pre-xgy67d774dmbczarnlay7g-888551488877.asia-northeast1.run.app';

  const sharedAppUrl = origin.includes('ais-dev-')
    ? origin.replace('ais-dev-', 'ais-pre-')
    : origin.includes('localhost') || origin.includes('127.0.0.1')
      ? 'https://ais-pre-xgy67d774dmbczarnlay7g-888551488877.asia-northeast1.run.app'
      : origin;

  const scriptSnippet = `<!-- Dán 1 dòng này trước thẻ </body> trên website của bạn -->\n<script src="${sharedAppUrl}/embed-widget.js" data-tab="${defaultTab}" data-lang="${lang}" defer></script>`;

  const iframeSnippet = `<iframe\n  src="${sharedAppUrl}/?embed=1&tab=${defaultTab}&lang=${lang}"\n  title="DIGITAL SOS — AI Digital Safety Assistant"\n  width="100%"\n  height="${iframeHeight}"\n  style="border: 1px solid #e2e8f0; border-radius: 12px; background: #f8fafc;"\n  loading="lazy"\n></iframe>`;

  const apiSnippet = `// Gọi API kiểm tra đường link từ website của bạn\nconst res = await fetch('${sharedAppUrl}/api/analyze-link', {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/json' },\n  body: JSON.stringify({\n    url: 'http://vietcombank-xacthuc-otp.xyz/login',\n    language: '${lang}'\n  })\n});\nconst { report } = await res.json();\nconsole.log(report.score, report.riskLevel, report.signals);`;

  const activeSnippet =
    method === 'script'
      ? scriptSnippet
      : method === 'iframe'
        ? iframeSnippet
        : apiSnippet;

  const handleCopy = async (code: string, id: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  return (
    <section
      id="website-integration"
      className="rounded-xl border border-slate-700 bg-surface-2 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-700 pb-4">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-cyan-300">
            <Code2 className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100">
              {lang === 'vi'
                ? '🌐 Tích hợp & Chia sẻ DIGITAL SOS'
                : '🌐 Apply & Share DIGITAL SOS'}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-300">
              {lang === 'vi'
                ? 'Mở ứng dụng DIGITAL SOS bằng Shared App URL sau khi chia sẻ công khai, hoặc chọn 1 trong 3 cách nhúng vào website của bạn.'
                : 'Open DIGITAL SOS via the public Shared App URL below, or embed it onto your own website using 1 of 3 methods.'}
            </p>
          </div>
        </div>

        {onOpenEmbedPreview && (
          <button
            type="button"
            onClick={onOpenEmbedPreview}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-700 bg-cyan-50 px-3.5 py-2 text-xs font-semibold text-cyan-900 transition-colors hover:bg-cyan-100 whitespace-nowrap"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            <span>
              {lang === 'vi' ? 'Xem thử giao diện nhúng' : 'Preview Embed Mode'}
            </span>
          </button>
        )}
      </div>

      {/* Direct Shared App URL Box */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-cyan-200 bg-cyan-50/70 p-3.5">
        <div className="min-w-0 flex-1">
          <p className="text-xs font-bold text-cyan-950">
            {lang === 'vi'
              ? '🔗 Link mở ứng dụng DIGITAL SOS (Shared App URL công khai)'
              : '🔗 Public Shared App URL'}
          </p>
          <p className="mt-1 truncate font-mono text-xs text-cyan-900" title={sharedAppUrl}>
            {sharedAppUrl}
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleCopy(sharedAppUrl, 'shared-url')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-700 bg-surface-2 px-3 py-1.5 text-xs font-semibold text-cyan-900 transition-colors hover:bg-cyan-100"
          >
            {copiedId === 'shared-url' ? (
              <>
                <Check className="h-3.5 w-3.5" />
                <span>{lang === 'vi' ? 'Đã sao chép link' : 'Link Copied'}</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>{lang === 'vi' ? 'Sao chép link' : 'Copy Link'}</span>
              </>
            )}
          </button>
          <a
            href={sharedAppUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-slate-800"
          >
            <span>{lang === 'vi' ? 'Mở link' : 'Open'}</span>
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>

      {/* Method Selector */}
      <div className="mt-5 grid grid-cols-1 gap-2 sm:grid-cols-3">
        <button
          type="button"
          onClick={() => setMethod('script')}
          className={`flex items-center gap-2.5 rounded-lg border px-4 py-3 text-left text-xs transition-colors ${
            method === 'script'
              ? 'border-cyan-700 bg-cyan-50 text-cyan-950 font-semibold'
              : 'border-slate-700 bg-surface-2 text-slate-200 hover:bg-surface-1'
          }`}
        >
          <Sparkles className="h-4 w-4 shrink-0 text-cyan-700" />
          <div>
            <p>
              {lang === 'vi'
                ? '1. Nút nổi góc màn hình (<script>)'
                : '1. Floating Corner Button (<script>)'}
            </p>
            <p className="mt-0.5 font-normal text-[11px] text-slate-500">
              {lang === 'vi'
                ? 'Dán 1 dòng HTML, mở cửa sổ kiểm tra mọi nơi'
                : '1-line script, opens drawer anywhere'}
            </p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setMethod('iframe')}
          className={`flex items-center gap-2.5 rounded-lg border px-4 py-3 text-left text-xs transition-colors ${
            method === 'iframe'
              ? 'border-cyan-700 bg-cyan-50 text-cyan-950 font-semibold'
              : 'border-slate-700 bg-surface-2 text-slate-200 hover:bg-surface-1'
          }`}
        >
          <Layers className="h-4 w-4 shrink-0 text-cyan-700" />
          <div>
            <p>
              {lang === 'vi'
                ? '2. Nhúng trực tiếp (<iframe>)'
                : '2. Direct Page Embed (<iframe>)'}
            </p>
            <p className="mt-0.5 font-normal text-[11px] text-slate-500">
              {lang === 'vi'
                ? 'Phù hợp WordPress, Google Sites, trang trường học'
                : 'Ideal for WordPress, Google Sites, portals'}
            </p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setMethod('api')}
          className={`flex items-center gap-2.5 rounded-lg border px-4 py-3 text-left text-xs transition-colors ${
            method === 'api'
              ? 'border-cyan-700 bg-cyan-50 text-cyan-950 font-semibold'
              : 'border-slate-700 bg-surface-2 text-slate-200 hover:bg-surface-1'
          }`}
        >
          <Code2 className="h-4 w-4 shrink-0 text-cyan-700" />
          <div>
            <p>
              {lang === 'vi'
                ? '3. Gọi API & Copied Modules'
                : '3. REST API & Source Modules'}
            </p>
            <p className="mt-0.5 font-normal text-[11px] text-slate-500">
              {lang === 'vi'
                ? 'Dành cho React, Next.js hoặc backend riêng'
                : 'For React, Next.js, or custom apps'}
            </p>
          </div>
        </button>
      </div>

      {/* Config controls for Script / Iframe */}
      {method !== 'api' && (
        <div className="mt-4 flex flex-wrap items-center gap-4 rounded-lg border border-slate-700 bg-surface-1 p-3.5 text-xs">
          <div className="flex items-center gap-2">
            <label htmlFor="embed-default-tab" className="font-semibold text-slate-200">
              {lang === 'vi' ? 'Mở sẵn công cụ:' : 'Default tool:'}
            </label>
            <select
              id="embed-default-tab"
              value={defaultTab}
              onChange={(e) => setDefaultTab(e.target.value as EmbedDefaultTab)}
              className="rounded-md border border-slate-300 bg-surface-2 px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="scanner">SOS Message Scanner</option>
              <option value="link">SOS Link Checker</option>
              <option value="assistant">SOS AI Assistant</option>
            </select>
          </div>

          {method === 'iframe' && (
            <div className="flex items-center gap-2">
              <label htmlFor="embed-height" className="font-semibold text-slate-200">
                {lang === 'vi' ? 'Chiều cao:' : 'Height:'}
              </label>
              <select
                id="embed-height"
                value={iframeHeight}
                onChange={(e) =>
                  setIframeHeight(e.target.value as '580' | '680' | '780')
                }
                className="rounded-md border border-slate-300 bg-surface-2 px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="580">580px</option>
                <option value="680">680px</option>
                <option value="780">780px</option>
              </select>
            </div>
          )}
        </div>
      )}

      {/* Copyable Code Box */}
      <div className="mt-4 overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
          <span className="font-mono">
            {method === 'script'
              ? 'index.html'
              : method === 'iframe'
                ? 'embed.html'
                : 'integration.js'}
          </span>
          <button
            type="button"
            onClick={() => void handleCopy(activeSnippet, method)}
            className="inline-flex items-center gap-1.5 rounded bg-slate-800 px-2.5 py-1 text-xs font-semibold text-cyan-300 transition-colors hover:bg-slate-700"
          >
            {copiedId === method ? (
              <>
                <Check className="h-3.5 w-3.5" />
                <span>{lang === 'vi' ? 'Đã sao chép' : 'Copied'}</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>{lang === 'vi' ? 'Sao chép mã' : 'Copy snippet'}</span>
              </>
            )}
          </button>
        </div>
        <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-100">
          <code>{activeSnippet}</code>
        </pre>
      </div>

      {/* Step-by-step instructions */}
      <div className="mt-4 grid grid-cols-1 gap-3 text-xs text-slate-300 md:grid-cols-2">
        <div className="rounded-lg border border-slate-700 bg-surface-1 p-3.5">
          <p className="font-semibold text-slate-100">
            {lang === 'vi'
              ? 'Lưu ý khi gắn vào Website riêng'
              : 'Using on your own live domain'}
          </p>
          <p className="mt-1 leading-relaxed">
            {lang === 'vi'
              ? 'Hãy triển khai (Deploy) ứng dụng DIGITAL SOS này hoặc dùng Shared App URL công khai rồi thay đường dẫn trong đoạn mã trên vào trang web của bạn (HTML, WordPress Custom HTML, hoặc Google Sites > Nhúng).'
              : 'Deploy this app (or use your published Shared App URL) and paste the snippet above into your HTML, WordPress Custom HTML block, or Google Sites Embed widget.'}
          </p>
        </div>
        <div className="rounded-lg border border-slate-700 bg-surface-1 p-3.5">
          <p className="font-semibold text-slate-100">
            {lang === 'vi'
              ? 'Nếu muốn ghép mã nguồn trực tiếp vào dự án React/Express'
              : 'Merging directly into a React/Express codebase'}
          </p>
          <p className="mt-1 leading-relaxed">
            {lang === 'vi'
              ? 'Sao chép 4 tệp cốt lõi: src/utils/riskEngine.ts, src/data/threatIntel.ts, src/components/RiskReportCard.tsx và các route /api/* trong server.ts vào dự án của bạn.'
              : 'Copy the 4 core modules: src/utils/riskEngine.ts, src/data/threatIntel.ts, src/components/RiskReportCard.tsx, and the /api/* routes from server.ts.'}
          </p>
        </div>
      </div>
    </section>
  );
}

