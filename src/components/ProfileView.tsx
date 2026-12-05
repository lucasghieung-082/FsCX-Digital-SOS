import { useEffect, useRef, useState } from 'react';
import {
  BookMarked,
  Camera,
  Check,
  RotateCcw,
  Shield,
  Trash2,
  User,
} from 'lucide-react';
import { ACADEMY_CHALLENGES, ACADEMY_LESSONS } from '../data/threatIntel';
import { getCopy } from '../i18n/translations';
import type {
  AcademyProgress,
  AgeAudience,
  Language,
  UserProfile,
  UserRole,
} from '../types/safety';
import { EmbedGuidePanel } from './EmbedGuidePanel';
import { AVATAR_PRESETS, UserAvatar } from './UserAvatar';

interface ProfileViewProps {
  lang: Language;
  profile: UserProfile;
  academy: AcademyProgress;
  historyCount: number;
  onUpdateProfile: (patch: Partial<UserProfile>) => void;
  onClearAllData: () => void;
  onOpenEmbedPreview: () => void;
}

function resizeImageToAvatarDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const size = 160;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          reject(new Error('Canvas context unavailable'));
          return;
        }
        const minSide = Math.min(img.width, img.height);
        const sx = (img.width - minSide) / 2;
        const sy = (img.height - minSide) / 2;
        ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, size, size);
        resolve(canvas.toDataURL('image/jpeg', 0.85));
      };
      img.onerror = () => reject(new Error('Invalid image file'));
      img.src = String(reader.result);
    };
    reader.onerror = () => reject(new Error('Failed to read image file'));
    reader.readAsDataURL(file);
  });
}

export function ProfileView({
  lang,
  profile,
  academy,
  historyCount,
  onUpdateProfile,
  onClearAllData,
  onOpenEmbedPreview,
}: ProfileViewProps) {
  const t = getCopy(lang).profile;
  const avatarInputRef = useRef<HTMLInputElement>(null);

  const [draftName, setDraftName] = useState(profile.displayName);
  const [draftRole, setDraftRole] = useState<UserRole>(profile.role);
  const [draftGroup, setDraftGroup] = useState(profile.classOrGroup);
  const [draftAudience, setDraftAudience] = useState<AgeAudience>(profile.ageAudience);
  const [draftLargeText, setDraftLargeText] = useState(profile.largeTextMode);
  const [draftAvatarType, setDraftAvatarType] = useState<'preset' | 'custom'>(
    profile.avatarType
  );
  const [draftPresetId, setDraftPresetId] = useState(profile.avatarPresetId);
  const [draftCustomDataUrl, setDraftCustomDataUrl] = useState<string | undefined>(
    profile.avatarCustomDataUrl
  );
  const [avatarError, setAvatarError] = useState<string | null>(null);
  const [saveFeedback, setSaveFeedback] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);

  useEffect(() => {
    setDraftName(profile.displayName);
  }, [profile.displayName]);

  useEffect(() => {
    setDraftRole(profile.role);
  }, [profile.role]);

  useEffect(() => {
    setDraftGroup(profile.classOrGroup);
  }, [profile.classOrGroup]);

  useEffect(() => {
    setDraftAudience(profile.ageAudience);
  }, [profile.ageAudience]);

  useEffect(() => {
    setDraftLargeText(profile.largeTextMode);
  }, [profile.largeTextMode]);

  useEffect(() => {
    setDraftAvatarType(profile.avatarType);
  }, [profile.avatarType]);

  useEffect(() => {
    setDraftPresetId(profile.avatarPresetId);
  }, [profile.avatarPresetId]);

  useEffect(() => {
    setDraftCustomDataUrl(profile.avatarCustomDataUrl);
  }, [profile.avatarCustomDataUrl]);

  const roles: Array<{ id: UserRole; labelVi: string; labelEn: string }> = [
    { id: 'student', labelVi: 'Học sinh / Sinh viên', labelEn: 'Student' },
    { id: 'parent', labelVi: 'Phụ huynh', labelEn: 'Parent' },
    { id: 'teacher', labelVi: 'Giáo viên', labelEn: 'Teacher' },
    { id: 'community', labelVi: 'Người dùng phổ thông', labelEn: 'Community User' },
  ];

  const audiences: Array<{ id: AgeAudience; labelVi: string; labelEn: string }> = [
    { id: 'elementary', labelVi: 'Tiểu học (7–11 tuổi)', labelEn: 'Kids (7–11)' },
    { id: 'middle', labelVi: 'THCS / THPT', labelEn: 'Teens / Students' },
    { id: 'adult', labelVi: 'Phụ huynh / Giáo viên', labelEn: 'Parents / Teachers' },
  ];

  const handleAvatarUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      setAvatarError(
        lang === 'vi'
          ? 'Vui lòng chọn tệp ảnh hợp lệ (PNG, JPG, WEBP).'
          : 'Please select a valid image file (PNG, JPG, WEBP).'
      );
      return;
    }
    setAvatarError(null);
    try {
      const dataUrl = await resizeImageToAvatarDataUrl(file);
      setDraftAvatarType('custom');
      setDraftCustomDataUrl(dataUrl);
      onUpdateProfile({
        avatarType: 'custom',
        avatarCustomDataUrl: dataUrl,
      });
      setSaveFeedback(true);
      setTimeout(() => setSaveFeedback(false), 2500);
    } catch {
      setAvatarError(
        lang === 'vi'
          ? 'Không thể xử lý ảnh này. Hãy thử ảnh PNG hoặc JPG khác.'
          : 'Unable to process this image. Try another PNG or JPG.'
      );
    }
  };

  const handleSaveAccount = (e: React.FormEvent) => {
    e.preventDefault();
    const finalName =
      draftName.trim() || (lang === 'vi' ? 'Thành viên DIGITAL SOS' : 'DIGITAL SOS Member');
    setDraftName(finalName);
    onUpdateProfile({
      displayName: finalName,
      role: draftRole,
      classOrGroup: draftGroup.trim(),
      ageAudience: draftAudience,
      largeTextMode: draftLargeText,
      avatarType: draftAvatarType,
      avatarPresetId: draftPresetId,
      avatarCustomDataUrl: draftCustomDataUrl,
    });
    setSaveFeedback(true);
    setTimeout(() => setSaveFeedback(false), 2500);
  };

  const currentRoleLabel =
    roles.find((r) => r.id === draftRole)?.[lang === 'vi' ? 'labelVi' : 'labelEn'] ||
    '';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">
          {t.title}
        </h1>
        <p className="mt-1 text-sm text-slate-300">{t.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Account Customization: Name & Avatar */}
        <form
          onSubmit={handleSaveAccount}
          className="space-y-5 rounded-xl border border-slate-700 bg-surface-2 p-6 lg:col-span-7"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <User className="h-4 w-4 text-cyan-700" />
              <h2 className="text-sm font-semibold text-slate-100">
                {lang === 'vi'
                  ? 'Tài khoản cá nhân (Tên & Ảnh đại diện)'
                  : 'Account Profile (Name & Avatar)'}
              </h2>
            </div>
            {saveFeedback && (
              <span
                role="status"
                className="inline-flex items-center gap-1 rounded-md border border-teal-200 bg-teal-50 px-2.5 py-1 text-xs font-semibold text-teal-800"
              >
                <Check className="h-3.5 w-3.5" />
                <span>
                  {lang === 'vi' ? 'Đã lưu thay đổi tài khoản' : 'Account saved'}
                </span>
              </span>
            )}
          </div>

          {/* Live Account Preview & Avatar Controls */}
          <div className="flex flex-col gap-5 rounded-xl border border-slate-700 bg-surface-1/70 p-4 sm:flex-row sm:items-center">
            <UserAvatar
              profile={{
                displayName: draftName,
                avatarType: draftAvatarType,
                avatarPresetId: draftPresetId,
                avatarCustomDataUrl: draftCustomDataUrl,
              }}
              size="xl"
            />
            <div className="min-w-0 flex-1 space-y-2">
              <div>
                <p className="truncate text-base font-bold text-slate-100">
                  {draftName || (lang === 'vi' ? 'Chưa đặt tên' : 'Unnamed User')}
                </p>
                <p className="text-xs text-slate-300">
                  {currentRoleLabel}
                  {draftGroup ? ` · ${draftGroup}` : ''}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={avatarInputRef}
                  id="account-avatar-upload"
                  type="file"
                  accept="image/*"
                  onChange={handleAvatarUpload}
                  className="sr-only"
                />
                <label
                  htmlFor="account-avatar-upload"
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-surface-2 px-3 py-1.5 text-xs font-semibold text-slate-800 transition-colors hover:bg-surface-1"
                >
                  <Camera className="h-3.5 w-3.5 text-cyan-700" />
                  <span>
                    {lang === 'vi' ? 'Tải ảnh đại diện' : 'Upload Avatar Photo'}
                  </span>
                </label>

                {draftAvatarType === 'custom' && draftCustomDataUrl && (
                  <button
                    type="button"
                    onClick={() => {
                      setDraftAvatarType('preset');
                      setDraftCustomDataUrl(undefined);
                      onUpdateProfile({
                        avatarType: 'preset',
                        avatarCustomDataUrl: undefined,
                      });
                      if (avatarInputRef.current) {
                        avatarInputRef.current.value = '';
                      }
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-surface-2 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-surface-1"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>{lang === 'vi' ? 'Dùng avatar mẫu' : 'Use Preset'}</span>
                  </button>
                )}
              </div>

              {avatarError && (
                <p className="text-xs font-medium text-red-700">{avatarError}</p>
              )}
            </div>
          </div>

          {/* Preset Avatar Picker */}
          <div>
            <p className="text-xs font-semibold text-slate-200">
              {lang === 'vi' ? 'Chọn màu ảnh đại diện có sẵn' : 'Choose Avatar Theme'}
            </p>
            <div className="mt-2.5 flex flex-wrap items-center gap-2.5">
              {AVATAR_PRESETS.map((preset) => {
                const isSelected =
                  draftAvatarType === 'preset' && draftPresetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    aria-label={lang === 'vi' ? preset.labelVi : preset.labelEn}
                    onClick={() => {
                      setDraftAvatarType('preset');
                      setDraftPresetId(preset.id);
                      onUpdateProfile({
                        avatarType: 'preset',
                        avatarPresetId: preset.id,
                      });
                    }}
                    className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      isSelected
                        ? 'border-cyan-700 bg-cyan-50 text-cyan-950'
                        : 'border-slate-700 bg-surface-2 text-slate-200 hover:border-slate-300'
                    }`}
                  >
                    <span
                      className={`h-4 w-4 rounded-full ${preset.bgClass}`}
                      aria-hidden="true"
                    />
                    <span>{lang === 'vi' ? preset.labelVi : preset.labelEn}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="profile-display-name"
                className="block text-xs font-semibold text-slate-200"
              >
                {lang === 'vi' ? 'Tên hiển thị' : 'Display Name'}
              </label>
              <input
                id="profile-display-name"
                type="text"
                value={draftName}
                onChange={(e) => setDraftName(e.target.value)}
                placeholder={lang === 'vi' ? 'Nhập tên của bạn…' : 'Enter your name…'}
                className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2 text-sm text-slate-100 focus:border-cyan-700 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="profile-role"
                className="block text-xs font-semibold text-slate-200"
              >
                {lang === 'vi' ? 'Đối tượng sử dụng' : 'Role'}
              </label>
              <select
                id="profile-role"
                value={draftRole}
                onChange={(e) => setDraftRole(e.target.value as UserRole)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-surface-2 px-3.5 py-2 text-sm text-slate-100 focus:border-cyan-700 focus:outline-none"
              >
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {lang === 'vi' ? r.labelVi : r.labelEn}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="profile-group"
                className="block text-xs font-semibold text-slate-200"
              >
                {lang === 'vi' ? 'Lớp học / Nhóm cộng đồng' : 'Class / Group'}
              </label>
              <input
                id="profile-group"
                type="text"
                value={draftGroup}
                onChange={(e) => setDraftGroup(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2 text-sm text-slate-100 focus:border-cyan-700 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="profile-audience"
                className="block text-xs font-semibold text-slate-200"
              >
                {lang === 'vi' ? 'Mức giải thích mặc định' : 'Reading Level'}
              </label>
              <select
                id="profile-audience"
                value={draftAudience}
                onChange={(e) => {
                  const next = e.target.value as AgeAudience;
                  setDraftAudience(next);
                  onUpdateProfile({ ageAudience: next });
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-surface-2 px-3.5 py-2 text-sm text-slate-100 focus:border-cyan-700 focus:outline-none"
              >
                {audiences.map((a) => (
                  <option key={a.id} value={a.id}>
                    {lang === 'vi' ? a.labelVi : a.labelEn}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-700 pt-4">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-slate-200">
              <input
                type="checkbox"
                checked={draftLargeText}
                onChange={(e) => {
                  const next = e.target.checked;
                  setDraftLargeText(next);
                  onUpdateProfile({ largeTextMode: next });
                }}
                className="h-4 w-4 rounded border-slate-300 text-cyan-700"
              />
              <span>
                {lang === 'vi'
                  ? 'Bật chế độ chữ lớn dễ đọc'
                  : 'Enable Large Text Mode'}
              </span>
            </label>

            <button
              type="submit"
              data-testid="save-account-btn"
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-cyan-800 whitespace-nowrap"
            >
              <Check className="h-4 w-4" />
              <span>
                {lang === 'vi' ? 'Lưu thông tin tài khoản' : 'Save Account'}
              </span>
            </button>
          </div>
        </form>

        {/* Academy Achievements & Privacy Controls */}
        <section className="space-y-5 rounded-xl border border-slate-700 bg-surface-2 p-6 lg:col-span-5">
          <div className="flex items-center gap-2.5">
            <Shield className="h-4 w-4 text-cyan-700" />
            <h2 className="text-sm font-semibold text-slate-100">
              {lang === 'vi'
                ? 'Thành tích & Quyền riêng tư'
                : 'Achievements & Privacy'}
            </h2>
          </div>

          <div className="grid grid-cols-3 gap-3 text-center">
            <div className="rounded-lg border border-slate-700 bg-surface-1 p-3">
              <p className="font-mono text-xl font-bold text-cyan-700 tabular-nums">
                {academy.xp}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">XP</p>
            </div>
            <div className="rounded-lg border border-slate-700 bg-surface-1 p-3">
              <p className="font-mono text-xl font-bold text-slate-100 tabular-nums">
                {academy.completedLessons.length}/{ACADEMY_LESSONS.length}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                {lang === 'vi' ? 'Bài học' : 'Lessons'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-700 bg-surface-1 p-3">
              <p className="font-mono text-xl font-bold text-slate-100 tabular-nums">
                {academy.challengeCorrectIds.length}/{ACADEMY_CHALLENGES.length}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                {lang === 'vi' ? 'Thử thách' : 'Challenges'}
              </p>
            </div>
          </div>

          <div className="space-y-3 border-t border-slate-700 pt-4">
            <label className="flex cursor-pointer items-center justify-between gap-4">
              <span className="text-xs font-medium text-slate-200">
                {lang === 'vi'
                  ? 'Lưu lịch sử tóm tắt (đã che OTP, số tài khoản, email)'
                  : 'Save redacted scan summaries (OTP, account numbers & emails masked)'}
              </span>
              <input
                type="checkbox"
                checked={profile.consentSaveHistory}
                onChange={(e) =>
                  onUpdateProfile({ consentSaveHistory: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300 text-cyan-700"
              />
            </label>

            <div className="space-y-2 border-t border-slate-100 pt-3">
              <p className="text-xs text-slate-500">
                {lang === 'vi'
                  ? `Đang lưu ${historyCount} bản ghi tóm tắt trên trình duyệt này.`
                  : `${historyCount} redacted entries stored locally in this browser.`}
              </p>
              {!confirmWipe ? (
                <button
                  type="button"
                  onClick={() => setConfirmWipe(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-surface-2 px-3.5 py-2 text-xs font-semibold text-red-700 hover:bg-red-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>
                    {lang === 'vi'
                      ? 'Xóa toàn bộ dữ liệu cục bộ'
                      : 'Wipe All Local Data'}
                  </span>
                </button>
              ) : (
                <div className="flex flex-wrap items-center gap-2 rounded-lg border border-red-200 bg-red-50 p-3 text-xs">
                  <span className="font-medium text-red-900">
                    {lang === 'vi'
                      ? 'Xác nhận đặt lại hồ sơ & lịch sử?'
                      : 'Confirm resetting profile & history?'}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      onClearAllData();
                      setConfirmWipe(false);
                    }}
                    className="rounded bg-red-700 px-3 py-1 font-semibold text-white hover:bg-red-800"
                  >
                    {lang === 'vi' ? 'Xác nhận xóa' : 'Confirm'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmWipe(false)}
                    className="rounded border border-slate-300 bg-surface-2 px-3 py-1 font-medium text-slate-200"
                  >
                    {lang === 'vi' ? 'Hủy' : 'Cancel'}
                  </button>
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Website Integration / Embed Hub */}
      <EmbedGuidePanel lang={lang} onOpenEmbedPreview={onOpenEmbedPreview} />

      {/* Student Code & Architecture Guide */}
      <section className="rounded-xl border border-slate-700 bg-surface-2 p-6">
        <div className="flex items-center gap-2.5">
          <BookMarked className="h-4 w-4 text-cyan-700" />
          <h2 className="text-sm font-semibold text-slate-100">
            {lang === 'vi'
              ? 'Tài liệu hướng dẫn hiểu & giải thích mã nguồn (Dành cho nhóm học sinh)'
              : 'Code Architecture & Explanation Guide (For Student Team)'}
          </h2>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-slate-700 bg-surface-1 p-4 text-xs leading-relaxed text-slate-200">
            <h3 className="font-semibold text-slate-100">
              1. Bộ máy tính điểm minh bạch (Deterministic Risk Engine)
            </h3>
            <p className="mt-1.5">
              Điểm rủi ro (0–100) không do AI tự bịa mà được tính cộng dồn từ bộ tiêu chí kiểm chứng được trong{' '}
              <code className="font-mono text-slate-100">src/utils/riskEngine.ts</code>: yêu cầu OTP/mật khẩu (+30), link giả mạo thương hiệu (+35), tên miền .xyz/.top (+25), thúc ép thời gian (+15). Kết quả luôn dùng mức &ldquo;An toàn tương đối / Chưa phát hiện dấu hiệu nguy hiểm&rdquo; thay vì khẳng định an toàn tuyệt đối.
            </p>
          </div>

          <div className="rounded-lg border border-slate-700 bg-surface-1 p-4 text-xs leading-relaxed text-slate-200">
            <h3 className="font-semibold text-slate-100">
              2. Bảo mật Gemini API phía máy chủ (Server-Side Proxy)
            </h3>
            <p className="mt-1.5">
              Trình duyệt không bao giờ giữ khóa API. Mọi yêu cầu phân tích tin nhắn, đọc chữ ảnh chụp (OCR) và chatbot đều đi qua 3 endpoint Express trong{' '}
              <code className="font-mono text-slate-100">server.ts</code> (<code className="font-mono">/api/analyze-message</code>, <code className="font-mono">/api/analyze-link</code>, <code className="font-mono">/api/chat</code>).
            </p>
          </div>

          <div className="rounded-lg border border-slate-700 bg-surface-1 p-4 text-xs leading-relaxed text-slate-200">
            <h3 className="font-semibold text-slate-100">
              3. Liên kết ngữ cảnh giữa Scanner và SOS AI Assistant
            </h3>
            <p className="mt-1.5">
              Khi người dùng bấm &ldquo;Hỏi SOS nhé!&rdquo; trên báo cáo rủi ro, hệ thống chỉ chuyển phần tóm tắt đã che thông tin nhạy cảm (<code className="font-mono">redactSensitiveData</code>) sang chatbot để tư vấn ngay mà không cần nhập lại.
            </p>
          </div>

          <div className="rounded-lg border border-slate-700 bg-surface-1 p-4 text-xs leading-relaxed text-slate-200">
            <h3 className="font-semibold text-slate-100">
              4. Quyền riêng tư mặc định & dữ liệu thử nghiệm rõ ràng
            </h3>
            <p className="mt-1.5">
              Mặc định tắt lưu lịch sử nhạy cảm; mọi dữ liệu minh họa giao diện đều có nhãn cảnh báo tách biệt với kết quả quét thật. Chi tiết đầy đủ cho bài thuyết trình có trong tệp <code className="font-mono text-slate-100">ARCHITECTURE_GUIDE.md</code>.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}

