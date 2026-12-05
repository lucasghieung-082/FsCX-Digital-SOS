import type { UserProfile } from '../types/safety';

export interface AvatarPreset {
  id: string;
  labelVi: string;
  labelEn: string;
  bgClass: string;
  ringClass: string;
  textClass: string;
}

export const AVATAR_PRESETS: AvatarPreset[] = [
  {
    id: 'cyan-shield',
    labelVi: 'Khiên Xanh Dương',
    labelEn: 'Cyan Shield',
    bgClass: 'bg-cyan-700',
    ringClass: 'ring-cyan-200',
    textClass: 'text-white',
  },
  {
    id: 'navy-guardian',
    labelVi: 'Hộ Vệ Hải Quân',
    labelEn: 'Navy Guardian',
    bgClass: 'bg-slate-900',
    ringClass: 'ring-slate-300',
    textClass: 'text-cyan-300',
  },
  {
    id: 'teal-defender',
    labelVi: 'Lá Chắn Ngọc',
    labelEn: 'Teal Defender',
    bgClass: 'bg-teal-700',
    ringClass: 'ring-teal-200',
    textClass: 'text-white',
  },
  {
    id: 'indigo-scout',
    labelVi: 'Thám Hiểm Số',
    labelEn: 'Indigo Scout',
    bgClass: 'bg-indigo-700',
    ringClass: 'ring-indigo-200',
    textClass: 'text-white',
  },
  {
    id: 'amber-beacon',
    labelVi: 'Ngọn Hải Đăng',
    labelEn: 'Amber Beacon',
    bgClass: 'bg-amber-600',
    ringClass: 'ring-amber-200',
    textClass: 'text-white',
  },
  {
    id: 'emerald-safe',
    labelVi: 'An Toàn Xanh',
    labelEn: 'Emerald Safe',
    bgClass: 'bg-emerald-700',
    ringClass: 'ring-emerald-200',
    textClass: 'text-white',
  },
];

function getInitials(name: string): string {
  const cleaned = name.trim();
  if (!cleaned) return 'DS';
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length === 1) {
    return parts[0].slice(0, 2).toUpperCase();
  }
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

interface UserAvatarProps {
  profile: Pick<
    UserProfile,
    'displayName' | 'avatarType' | 'avatarPresetId' | 'avatarCustomDataUrl'
  >;
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl';
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<UserAvatarProps['size']>, string> = {
  xs: 'h-7 w-7 text-[11px]',
  sm: 'h-9 w-9 text-xs',
  md: 'h-10 w-10 text-sm',
  lg: 'h-14 w-14 text-base',
  xl: 'h-20 w-20 text-xl',
};

export function UserAvatar({
  profile,
  size = 'md',
  className = '',
}: UserAvatarProps) {
  const sizeClass = SIZE_CLASSES[size];
  const preset =
    AVATAR_PRESETS.find((p) => p.id === profile.avatarPresetId) || AVATAR_PRESETS[0];

  if (profile.avatarType === 'custom' && profile.avatarCustomDataUrl) {
    return (
      <img
        src={profile.avatarCustomDataUrl}
        alt={profile.displayName || 'User avatar'}
        className={`${sizeClass} shrink-0 rounded-full border border-slate-700 object-cover bg-slate-100 ${className}`}
      />
    );
  }

  return (
    <div
      aria-hidden="true"
      className={`${sizeClass} ${preset.bgClass} ${preset.textClass} shrink-0 flex items-center justify-center rounded-full font-bold tracking-tight select-none ring-2 ${preset.ringClass} ${className}`}
    >
      {getInitials(profile.displayName)}
    </div>
  );
}

