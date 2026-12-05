import { useState } from 'react';
import {
  AlertTriangle,
  Lock,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Trash2,
} from 'lucide-react';
import { getCopy } from '../i18n/translations';
import type { Language, SafetyLevel, ScanHistoryEntry } from '../types/safety';

type HistoryFilter = 'all' | 'high' | 'message' | 'link';

interface HistoryViewProps {
  lang: Language;
  history: ScanHistoryEntry[];
  consentSaveHistory: boolean;
  onToggleConsent: (next: boolean) => void;
  onClearHistory: () => void;
  onDeleteItem: (id: string) => void;
  onAskAiFromHistory: (entry: ScanHistoryEntry) => void;
}

export function HistoryView({
  lang,
  history,
  consentSaveHistory,
  onToggleConsent,
  onClearHistory,
  onDeleteItem,
  onAskAiFromHistory,
}: HistoryViewProps) {
  const t = getCopy(lang).history;
  const r = getCopy(lang).report;
  const [filter, setFilter] = useState<HistoryFilter>('all');

  const LEVEL_BADGE: Record<
    SafetyLevel,
    { label: string; textClass: string; Icon: typeof ShieldCheck }
  > = {
    LEVEL_1_SAFE_RELATIVE: {
      label: r.level1Title,
      textClass: 'text-emerald-700',
      Icon: ShieldCheck,
    },
    LEVEL_2_CAUTION: {
      label: r.level2Title,
      textClass: 'text-amber-800',
      Icon: AlertTriangle,
    },
    LEVEL_3_SUSPICIOUS: {
      label: r.level3Title,
      textClass: 'text-orange-700',
      Icon: ShieldQuestion,
    },
    LEVEL_4_DANGER: {
      label: r.level4Title,
      textClass: 'text-red-700',
      Icon: ShieldAlert,
    },
  };

  const filteredHistory = history.filter((item) => {
    if (filter === 'high') {
      return (
        item.riskLevel === 'LEVEL_4_DANGER' ||
        item.riskLevel === 'LEVEL_3_SUSPICIOUS'
      );
    }
    if (filter === 'link') return item.sourceType === 'link';
    if (filter === 'message') return item.sourceType !== 'link';
    return true;
  });

  const filters: Array<{ id: HistoryFilter; labelVi: string; labelEn: string }> = [
    { id: 'all', labelVi: 'Tất cả', labelEn: 'All' },
    { id: 'high', labelVi: 'Nguy cơ cao / Đáng ngờ', labelEn: 'High / Suspicious' },
    { id: 'message', labelVi: 'Tin nhắn & Email', labelEn: 'Messages' },
    { id: 'link', labelVi: 'Đường link', labelEn: 'Links' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            {t.title}
          </h1>
          <p className="mt-1 text-sm text-slate-300">{t.subtitle}</p>
        </div>
        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearHistory}
            className="inline-flex items-center gap-2 rounded-lg border border-red-200 bg-surface-2 px-4 py-2 text-xs font-semibold text-red-700 transition-colors hover:bg-red-50 whitespace-nowrap"
          >
            <Trash2 className="h-4 w-4" />
            <span>{t.clearAll}</span>
          </button>
        )}
      </div>

      {/* Privacy Consent Card */}
      <section className="rounded-xl border border-slate-700 bg-surface-2 p-5 sm:p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-200">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                {t.privacyTitle}
              </h2>
              <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-300">
                {t.privacyDesc}
              </p>
            </div>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-3 shrink-0">
            <input
              type="checkbox"
              checked={consentSaveHistory}
              onChange={(e) => onToggleConsent(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-cyan-700 focus:ring-cyan-700"
            />
            <span className="text-xs font-semibold text-slate-800">
              {t.consentToggle}
            </span>
          </label>
        </div>
      </section>

      {/* Filter Bar */}
      {history.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          {filters.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFilter(f.id)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                filter === f.id
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-700 bg-surface-2 text-slate-200 hover:bg-surface-1'
              }`}
            >
              {lang === 'vi' ? f.labelVi : f.labelEn}
            </button>
          ))}
        </div>
      )}

      {/* History Table / List */}
      {history.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-surface-2 p-10 text-center">
          <h3 className="text-base font-semibold text-slate-100">{t.emptyTitle}</h3>
          <p className="mt-1.5 text-sm text-slate-500">
            {consentSaveHistory ? t.emptyEnabled : t.emptyDisabled}
          </p>
        </div>
      ) : filteredHistory.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-surface-2 p-8 text-center">
          <p className="text-sm text-slate-300">
            {lang === 'vi'
              ? 'Không có bản ghi nào khớp với bộ lọc đang chọn.'
              : 'No history entries match the selected filter.'}
          </p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-700 bg-surface-2">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-700 bg-surface-1 text-xs text-slate-500">
                <tr>
                  <th className="px-5 py-3 font-semibold">
                    {lang === 'vi' ? 'Loại' : 'Type'}
                  </th>
                  <th className="px-5 py-3 font-semibold">
                    {lang === 'vi'
                      ? 'Nội dung tóm tắt (Đã ẩn dữ liệu nhạy cảm)'
                      : 'Redacted Summary'}
                  </th>
                  <th className="px-5 py-3 font-semibold">
                    {lang === 'vi' ? 'Cấp độ' : 'Safety Level'}
                  </th>
                  <th className="px-5 py-3 text-right font-semibold">
                    {lang === 'vi' ? 'Điểm' : 'Score'}
                  </th>
                  <th className="px-5 py-3 font-semibold">
                    {lang === 'vi' ? 'Thời gian' : 'Time'}
                  </th>
                  <th className="px-5 py-3 text-right font-semibold">
                    {lang === 'vi' ? 'Thao tác' : 'Actions'}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredHistory.map((item) => {
                  const badge =
                    LEVEL_BADGE[item.riskLevel] || LEVEL_BADGE.LEVEL_2_CAUTION;
                  const LevelIcon = badge.Icon;

                  return (
                    <tr key={item.id} className="hover:bg-surface-1/70">
                      <td className="px-5 py-3.5 font-mono text-xs font-semibold uppercase text-slate-200">
                        {item.sourceType}
                      </td>
                      <td className="max-w-xs truncate px-5 py-3.5 text-xs text-slate-200">
                        {item.redactedPreview}
                      </td>
                      <td className="px-5 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-semibold ${badge.textClass}`}
                        >
                          <LevelIcon className="h-3.5 w-3.5 shrink-0" />
                          <span>{badge.label}</span>
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right font-mono text-xs font-bold text-slate-100 tabular-nums">
                        {item.score}/100
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-500 tabular-nums">
                        {new Date(item.checkedAt).toLocaleString(
                          lang === 'vi' ? 'vi-VN' : 'en-US'
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onAskAiFromHistory(item)}
                            className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-700 hover:text-cyan-800 whitespace-nowrap"
                          >
                            <MessageSquare className="h-3.5 w-3.5" />
                            <span>{lang === 'vi' ? 'Hỏi AI' : 'Ask AI'}</span>
                          </button>
                          <button
                            type="button"
                            aria-label={lang === 'vi' ? 'Xóa dòng này' : 'Delete entry'}
                            onClick={() => onDeleteItem(item.id)}
                            className="rounded p-1 text-slate-400 hover:bg-red-50 hover:text-red-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

