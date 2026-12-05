import { useState } from 'react';
import {
  Award,
  BookOpen,
  CheckCircle2,
  Gamepad2,
  HelpCircle,
  RotateCcw,
  ShieldCheck,
  Trophy,
  XCircle,
} from 'lucide-react';
import academyBannerImg from '../assets/images/academy_cyber_banner_1794988463481.jpg';
import {
  ACADEMY_CHALLENGES,
  ACADEMY_LESSONS,
  ACADEMY_QUIZ,
  PLAY_TO_PROTECT_LEVELS,
  SAMPLE_LEADERBOARD,
} from '../data/threatIntel';
import { getCopy } from '../i18n/translations';
import type { AcademyProgress, Language, UserProfile } from '../types/safety';
import { UserAvatar } from './UserAvatar';

type AcademyTab = 'play' | 'learn' | 'quiz' | 'challenge' | 'leaderboard';

interface CyberAcademyProps {
  lang: Language;
  progress: AcademyProgress;
  profile: UserProfile;
  onCompleteLesson: (lessonId: string) => void;
  onQuizFinish: (scorePercent: number, xpEarned: number) => void;
  onChallengeAnswer: (challengeId: string, isCorrect: boolean) => void;
}

export function CyberAcademy({
  lang,
  progress,
  profile,
  onCompleteLesson,
  onQuizFinish,
  onChallengeAnswer,
}: CyberAcademyProps) {
  const t = getCopy(lang).academy;
  const [activeTab, setActiveTab] = useState<AcademyTab>('play');

  // Play-to-Protect (10 Levels) state
  const [playIdx, setPlayIdx] = useState(0);
  const [playPickedIdx, setPlayPickedIdx] = useState<number | null>(null);
  const [playStars, setPlayStars] = useState<Record<string, boolean>>({});
  const currentPlay = PLAY_TO_PROTECT_LEVELS[playIdx];

  // Quiz state
  const [quizAnswers, setQuizAnswers] = useState<Record<string, number>>({});
  const [quizSubmitted, setQuizSubmitted] = useState(false);

  // Challenge state (01/10 .. 10/10)
  const [challengeIdx, setChallengeIdx] = useState(0);
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [checkedChallenge, setCheckedChallenge] = useState(false);

  const currentChallenge = ACADEMY_CHALLENGES[challengeIdx];

  const handlePlayPick = (choiceIdx: number) => {
    if (playPickedIdx !== null) return;
    setPlayPickedIdx(choiceIdx);
    const isSafe = currentPlay.safeChoiceIndexes.includes(choiceIdx);
    if (isSafe) {
      setPlayStars((prev) => ({ ...prev, [currentPlay.id]: true }));
      onChallengeAnswer(currentPlay.id, true);
    }
  };

  const handleSubmitQuiz = () => {
    let correctCount = 0;
    for (const q of ACADEMY_QUIZ) {
      if (quizAnswers[q.id] === q.correctIndex) correctCount += 1;
    }
    const percent = Math.round((correctCount / ACADEMY_QUIZ.length) * 100);
    setQuizSubmitted(true);
    onQuizFinish(percent, correctCount * 25);
  };

  const handleCheckChallenge = () => {
    if (selectedOption === null) return;
    const isCorrect = selectedOption === currentChallenge.correctIndex;
    setCheckedChallenge(true);
    onChallengeAnswer(currentChallenge.id, isCorrect);
  };

  const handleNextChallenge = () => {
    setSelectedOption(null);
    setCheckedChallenge(false);
    setChallengeIdx((i) => (i + 1) % ACADEMY_CHALLENGES.length);
  };

  const userAccuracy =
    progress.challengeCompletedIds.length > 0
      ? Math.round(
          (progress.challengeCorrectIds.length /
            progress.challengeCompletedIds.length) *
            100
        )
      : progress.quizBestScore;

  const combinedLeaderboard = [
    ...SAMPLE_LEADERBOARD,
    {
      id: 'current-user',
      name: profile.displayName || (lang === 'vi' ? 'Bạn (Học viên)' : 'You'),
      group: profile.classOrGroup || (lang === 'vi' ? 'Cộng đồng' : 'Community'),
      xp: progress.xp,
      accuracy: userAccuracy,
      isCurrentUser: true,
      isSamplePeer: false,
    },
  ].sort((a, b) => b.xp - a.xp);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="grid grid-cols-1 items-center gap-6 rounded-xl border border-slate-700 bg-surface-2 p-6 lg:grid-cols-12">
        <div className="space-y-2 lg:col-span-7">
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            {t.title}
          </h1>
          <p className="text-sm leading-relaxed text-slate-300">{t.subtitle}</p>
          <div className="flex flex-wrap items-center gap-4 pt-2 text-xs text-slate-300 font-mono tabular-nums">
            <span>
              XP: <strong className="text-cyan-700">{progress.xp}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {lang === 'vi' ? 'Bài học' : 'Lessons'}:{' '}
              <strong className="text-slate-100">
                {progress.completedLessons.length}/{ACADEMY_LESSONS.length}
              </strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {lang === 'vi' ? 'Màn chơi & Thử thách' : 'Completed'}:{' '}
              <strong className="text-slate-100">
                {progress.challengeCorrectIds.length}
              </strong>
            </span>
          </div>
        </div>
        <div className="overflow-hidden rounded-lg border border-slate-700 bg-surface-1 lg:col-span-5">
          <img
            src={academyBannerImg}
            alt={lang === 'vi' ? 'Minh họa Học viện An toàn mạng' : 'Cyber Safety Academy digital literacy illustration'}
            referrerPolicy="no-referrer"
            className="h-36 w-full object-cover"
          />
        </div>
      </div>

      {/* 5 Sub-tabs */}
      <div
        role="tablist"
        aria-label={lang === 'vi' ? 'Các mục của Học viện An toàn mạng' : 'Cyber Safety Academy sections'}
        className="flex flex-wrap gap-2 border-b border-slate-700 pb-3"
      >
        {(
          [
            { id: 'play', label: t.tabs.play, Icon: Gamepad2 },
            { id: 'learn', label: t.tabs.learn, Icon: BookOpen },
            { id: 'quiz', label: t.tabs.quiz, Icon: HelpCircle },
            { id: 'challenge', label: t.tabs.challenge, Icon: ShieldCheck },
            { id: 'leaderboard', label: t.tabs.leaderboard, Icon: Trophy },
          ] as const
        ).map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            onClick={() => setActiveTab(id)}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
              activeTab === id
                ? 'bg-slate-900 text-white'
                : 'border border-slate-700 bg-surface-2 text-slate-200 hover:bg-surface-1'
            }`}
          >
            <Icon className="h-4 w-4" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Tab 0: Play to Protect (10 Interactive Levels) */}
      {activeTab === 'play' && (
        <div className="rounded-xl border border-slate-700 bg-surface-2 p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700 pb-4">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-50 text-xl">
                {currentPlay.emoji}
              </span>
              <div>
                <p className="font-mono text-xs font-semibold text-cyan-800">
                  {lang === 'vi'
                    ? `MÀN ${currentPlay.level}/${PLAY_TO_PROTECT_LEVELS.length}`
                    : `LEVEL ${currentPlay.level}/${PLAY_TO_PROTECT_LEVELS.length}`}
                </p>
                <h2 className="text-lg font-bold text-slate-100">
                  {lang === 'vi' ? currentPlay.titleVi : currentPlay.titleEn}
                </h2>
              </div>
            </div>
            <span className="font-mono text-xs font-semibold text-slate-300 tabular-nums">
              {Object.values(playStars).filter(Boolean).length}/
              {PLAY_TO_PROTECT_LEVELS.length}{' '}
              {lang === 'vi' ? 'màn an toàn' : 'safe clears'}
            </span>
          </div>

          <p className="mt-5 rounded-xl border border-slate-700 bg-surface-1 p-4 text-base leading-relaxed text-slate-100">
            {lang === 'vi' ? currentPlay.promptVi : currentPlay.promptEn}
          </p>

          <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3">
            {currentPlay.choices.map((choice, idx) => {
              const isPicked = playPickedIdx === idx;
              const isSafe = currentPlay.safeChoiceIndexes.includes(idx);
              let style =
                'border-slate-700 bg-surface-2 text-slate-800 hover:border-cyan-600 hover:bg-cyan-50/40';
              if (playPickedIdx !== null) {
                if (isSafe) {
                  style = 'border-teal-600 bg-teal-50 text-teal-950 font-semibold';
                } else if (isPicked && !isSafe) {
                  style = 'border-red-400 bg-red-50 text-red-900';
                } else {
                  style = 'border-slate-700 bg-surface-1 text-slate-400';
                }
              }

              return (
                <button
                  key={idx}
                  type="button"
                  disabled={playPickedIdx !== null}
                  onClick={() => handlePlayPick(idx)}
                  className={`flex flex-col justify-between gap-3 rounded-xl border p-4 text-left text-sm transition-colors ${style}`}
                >
                  <span>{lang === 'vi' ? choice.labelVi : choice.labelEn}</span>
                  {playPickedIdx !== null && isSafe && (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-teal-700">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {lang === 'vi' ? 'Lựa chọn an toàn' : 'Safe choice'}
                    </span>
                  )}
                  {playPickedIdx !== null && isPicked && !isSafe && (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-red-700">
                      <XCircle className="h-3.5 w-3.5" />
                      {lang === 'vi' ? 'Nguy hiểm!' : 'Risky!'}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {playPickedIdx !== null && (
            <div
              role="status"
              className={`mt-5 rounded-xl border p-4 text-sm ${
                currentPlay.safeChoiceIndexes.includes(playPickedIdx)
                  ? 'border-teal-200 bg-teal-50 text-teal-950'
                  : 'border-amber-200 bg-amber-50 text-amber-950'
              }`}
            >
              <p className="font-semibold">
                {currentPlay.safeChoiceIndexes.includes(playPickedIdx)
                  ? lang === 'vi'
                    ? 'Tuyệt vời! Bạn đã xử lý an toàn (+30 XP)'
                    : 'Great job! Safe reaction (+30 XP)'
                  : lang === 'vi'
                    ? 'Cẩn thận! Hãy xem lại gợi ý an toàn:'
                    : 'Careful! Here is the safe tip:'}
              </p>
              <p className="mt-1 leading-relaxed">
                {lang === 'vi'
                  ? currentPlay.sosiFeedbackVi
                  : currentPlay.sosiFeedbackEn}
              </p>
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-700 pt-4">
            <div className="flex flex-wrap items-center gap-1.5">
              {PLAY_TO_PROTECT_LEVELS.map((lvl, idx) => (
                <button
                  key={lvl.id}
                  type="button"
                  onClick={() => {
                    setPlayIdx(idx);
                    setPlayPickedIdx(null);
                  }}
                  className={`h-7 w-7 rounded-md font-mono text-xs font-semibold transition-colors ${
                    idx === playIdx
                      ? 'bg-slate-900 text-white'
                      : playStars[lvl.id]
                        ? 'bg-teal-100 text-teal-900'
                        : 'bg-slate-100 text-slate-300 hover:bg-slate-200'
                  }`}
                >
                  {lvl.level}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              {playPickedIdx !== null && (
                <button
                  type="button"
                  onClick={() => setPlayPickedIdx(null)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-surface-2 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-surface-1"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{lang === 'vi' ? 'Chọn lại' : 'Retry'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setPlayPickedIdx(null);
                  setPlayIdx((i) => (i + 1) % PLAY_TO_PROTECT_LEVELS.length);
                }}
                className="rounded-lg bg-cyan-700 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-800"
              >
                {lang === 'vi' ? 'Màn tiếp theo' : 'Next Level'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Tab 1: Learn */}
      {activeTab === 'learn' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {ACADEMY_LESSONS.map((lesson) => {
            const isDone = progress.completedLessons.includes(lesson.id);
            return (
              <article
                key={lesson.id}
                className="flex flex-col justify-between rounded-xl border border-slate-700 bg-surface-2 p-6"
              >
                <div>
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
                    <span className="font-mono font-semibold text-cyan-800">
                      {lesson.number}. {lesson.durationMin}{' '}
                      {lang === 'vi' ? 'phút đọc' : 'min read'}
                    </span>
                    {isDone && (
                      <span className="inline-flex items-center gap-1 font-semibold text-teal-700">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {lang === 'vi' ? 'Đã hoàn thành' : 'Completed'}
                      </span>
                    )}
                  </div>
                  <h3 className="mt-2 text-base font-bold text-slate-100">
                    {lang === 'vi' ? lesson.titleVi : lesson.titleEn}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-300">
                    {lang === 'vi' ? lesson.summaryVi : lesson.summaryEn}
                  </p>
                  <ul className="mt-4 space-y-1.5 border-t border-slate-100 pt-3 text-xs text-slate-200">
                    {(lang === 'vi' ? lesson.keySignsVi : lesson.keySignsEn).map(
                      (sign, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-700" />
                          <span>{sign}</span>
                        </li>
                      )
                    )}
                  </ul>
                  <p className="mt-4 rounded-lg bg-surface-1 p-3 text-xs leading-relaxed text-slate-800">
                    <strong>{lang === 'vi' ? 'Cách xử lý:' : 'Action tip:'}</strong>{' '}
                    {lang === 'vi' ? lesson.actionTipVi : lesson.actionTipEn}
                  </p>
                </div>

                <div className="mt-4 pt-2">
                  <button
                    type="button"
                    disabled={isDone}
                    onClick={() => onCompleteLesson(lesson.id)}
                    className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition-colors ${
                      isDone
                        ? 'bg-slate-100 text-slate-500 cursor-default'
                        : 'bg-cyan-700 text-white hover:bg-cyan-800'
                    }`}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>
                      {isDone
                        ? lang === 'vi'
                          ? 'Đã nhận +20 XP'
                          : 'Earned +20 XP'
                        : lang === 'vi'
                          ? 'Đánh dấu đã học (+20 XP)'
                          : 'Mark Lesson Complete (+20 XP)'}
                    </span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Tab 2: Quiz */}
      {activeTab === 'quiz' && (
        <div className="space-y-5">
          {ACADEMY_QUIZ.map((q, qIdx) => {
            const chosen = quizAnswers[q.id];
            const options = lang === 'vi' ? q.optionsVi : q.optionsEn;
            return (
              <div
                key={q.id}
                className="rounded-xl border border-slate-700 bg-surface-2 p-6"
              >
                <p className="font-mono text-xs text-slate-500">
                  {lang === 'vi'
                    ? `Câu ${qIdx + 1}/${ACADEMY_QUIZ.length}`
                    : `Question ${qIdx + 1}/${ACADEMY_QUIZ.length}`}
                </p>
                <h3 className="mt-1.5 text-base font-semibold text-slate-100">
                  {lang === 'vi' ? q.questionVi : q.questionEn}
                </h3>
                <div className="mt-4 space-y-2.5">
                  {options.map((opt, optIdx) => {
                    const isSelected = chosen === optIdx;
                    const isCorrectOpt = optIdx === q.correctIndex;
                    let style =
                      'border-slate-700 bg-surface-2 text-slate-800 hover:border-cyan-600';
                    if (quizSubmitted) {
                      if (isCorrectOpt) {
                        style = 'border-teal-600 bg-teal-50 text-teal-950 font-medium';
                      } else if (isSelected && !isCorrectOpt) {
                        style = 'border-red-400 bg-red-50 text-red-900';
                      }
                    } else if (isSelected) {
                      style = 'border-cyan-700 bg-cyan-50 text-cyan-950 font-medium';
                    }

                    return (
                      <button
                        key={optIdx}
                        type="button"
                        disabled={quizSubmitted}
                        onClick={() =>
                          setQuizAnswers((prev) => ({ ...prev, [q.id]: optIdx }))
                        }
                        className={`flex w-full items-center justify-between gap-3 rounded-lg border px-4 py-3 text-left text-sm transition-colors ${style}`}
                      >
                        <span>{opt}</span>
                        {quizSubmitted && isCorrectOpt && (
                          <CheckCircle2 className="h-4 w-4 shrink-0 text-teal-700" />
                        )}
                        {quizSubmitted && isSelected && !isCorrectOpt && (
                          <XCircle className="h-4 w-4 shrink-0 text-red-700" />
                        )}
                      </button>
                    );
                  })}
                </div>
                {quizSubmitted && (
                  <p className="mt-3 rounded-lg bg-surface-1 p-3 text-xs leading-relaxed text-slate-200">
                    {lang === 'vi' ? q.explanationVi : q.explanationEn}
                  </p>
                )}
              </div>
            );
          })}

          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-700 bg-surface-2 p-5">
            {quizSubmitted ? (
              <>
                <p className="text-sm font-semibold text-slate-100">
                  {lang === 'vi' ? 'Kết quả trắc nghiệm:' : 'Quiz score:'}{' '}
                  <span className="font-mono text-cyan-700 tabular-nums">
                    {
                      ACADEMY_QUIZ.filter(
                        (q) => quizAnswers[q.id] === q.correctIndex
                      ).length
                    }
                    /{ACADEMY_QUIZ.length}
                  </span>
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setQuizAnswers({});
                    setQuizSubmitted(false);
                  }}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-surface-2 px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-surface-1"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{lang === 'vi' ? 'Làm lại bài' : 'Retry Quiz'}</span>
                </button>
              </>
            ) : (
              <>
                <p className="text-xs text-slate-500">
                  {lang === 'vi'
                    ? 'Chọn đáp án cho tất cả câu hỏi rồi bấm Nộp bài.'
                    : 'Select an answer for each question and submit.'}
                </p>
                <button
                  type="button"
                  disabled={Object.keys(quizAnswers).length < ACADEMY_QUIZ.length}
                  onClick={handleSubmitQuiz}
                  className="rounded-lg bg-cyan-700 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-cyan-800 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {lang === 'vi' ? 'Nộp bài trắc nghiệm' : 'Submit Quiz'}
                </button>
              </>
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Cyber Challenge (10 Scenarios) */}
      {activeTab === 'challenge' && (
        <div className="rounded-xl border border-slate-700 bg-surface-2 p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700 pb-4">
            <div>
              <p className="text-xs font-semibold tracking-wider text-cyan-800">
                CYBER CHALLENGE · {lang === 'vi' ? 'Tình huống' : 'Scenario'}{' '}
                <span className="font-mono tabular-nums">
                  {currentChallenge.indexLabel}
                </span>
              </p>
              <h2 className="mt-1 text-lg font-bold text-slate-100">
                {lang === 'vi' ? 'Bạn sẽ làm gì?' : 'What would you do?'}
              </h2>
            </div>
            <span className="text-xs font-medium text-slate-500">
              {lang === 'vi'
                ? currentChallenge.categoryVi
                : currentChallenge.categoryEn}
            </span>
          </div>

          <p className="mt-5 rounded-lg border border-slate-700 bg-surface-1 p-4 text-base leading-relaxed text-slate-100">
            {lang === 'vi'
              ? currentChallenge.scenarioVi
              : currentChallenge.scenarioEn}
          </p>

          <div className="mt-5 space-y-3">
            {(lang === 'vi'
              ? currentChallenge.optionsVi
              : currentChallenge.optionsEn
            ).map((option, idx) => {
              const letter = String.fromCharCode(65 + idx);
              const isSelected = selectedOption === idx;
              const isCorrect = idx === currentChallenge.correctIndex;
              let btnClass =
                'border-slate-700 bg-surface-2 text-slate-800 hover:border-cyan-600';
              if (checkedChallenge) {
                if (isCorrect) {
                  btnClass = 'border-teal-600 bg-teal-50 text-teal-950 font-semibold';
                } else if (isSelected && !isCorrect) {
                  btnClass = 'border-red-400 bg-red-50 text-red-900';
                }
              } else if (isSelected) {
                btnClass = 'border-cyan-700 bg-cyan-50 text-cyan-950 font-semibold';
              }

              return (
                <button
                  key={idx}
                  type="button"
                  disabled={checkedChallenge}
                  onClick={() => setSelectedOption(idx)}
                  className={`flex w-full items-center gap-3 rounded-lg border px-4 py-3.5 text-left text-sm transition-colors ${btnClass}`}
                >
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-slate-300 bg-surface-2 font-mono text-xs font-bold text-slate-800">
                    {letter}
                  </span>
                  <span className="flex-1">{option}</span>
                </button>
              );
            })}
          </div>

          {checkedChallenge && (
            <div
              role="status"
              className={`mt-5 rounded-lg border p-4 text-sm ${
                selectedOption === currentChallenge.correctIndex
                  ? 'border-teal-200 bg-teal-50 text-teal-950'
                  : 'border-amber-200 bg-amber-50 text-amber-950'
              }`}
            >
              <p className="font-semibold">
                {selectedOption === currentChallenge.correctIndex
                  ? lang === 'vi'
                    ? 'Chính xác! +30 XP'
                    : 'Correct! +30 XP'
                  : lang === 'vi'
                    ? 'Chưa an toàn — hãy xem giải thích:'
                    : 'Risky choice — see explanation:'}
              </p>
              <p className="mt-1 leading-relaxed">
                {lang === 'vi'
                  ? currentChallenge.feedbackVi
                  : currentChallenge.feedbackEn}
              </p>
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
              {ACADEMY_CHALLENGES.map((c, idx) => (
                <button
                  key={c.id}
                  type="button"
                  aria-label={`Scenario ${idx + 1}`}
                  onClick={() => {
                    setChallengeIdx(idx);
                    setSelectedOption(null);
                    setCheckedChallenge(false);
                  }}
                  className={`h-2.5 w-5 rounded-sm transition-colors ${
                    idx === challengeIdx
                      ? 'bg-cyan-700'
                      : progress.challengeCorrectIds.includes(c.id)
                        ? 'bg-teal-500'
                        : 'bg-slate-200'
                  }`}
                />
              ))}
            </div>

            {!checkedChallenge ? (
              <button
                type="button"
                disabled={selectedOption === null}
                onClick={handleCheckChallenge}
                className="rounded-lg bg-cyan-700 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-cyan-800 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {lang === 'vi' ? 'Kiểm tra đáp án' : 'Check Answer'}
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedOption(null);
                    setCheckedChallenge(false);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-surface-2 px-4 py-2.5 text-xs font-semibold text-slate-200 hover:bg-surface-1"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{lang === 'vi' ? 'Làm lại câu này' : 'Retry'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleNextChallenge}
                  className="rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800"
                >
                  {lang === 'vi' ? 'Tình huống tiếp theo' : 'Next Scenario'}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 4: Leaderboard */}
      {activeTab === 'leaderboard' && (
        <div className="overflow-hidden rounded-xl border border-slate-700 bg-surface-2">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700 px-6 py-4">
            <div className="flex items-center gap-2">
              <Award className="h-4 w-4 text-cyan-700" />
              <h2 className="text-sm font-semibold text-slate-100">
                {lang === 'vi'
                  ? 'Bảng xếp hạng lớp học & cộng đồng'
                  : 'Classroom & Community Leaderboard'}
              </h2>
            </div>
            <span className="text-xs text-slate-500">
              {lang === 'vi'
                ? 'Kết hợp điểm thực tế của bạn và dữ liệu mẫu lớp học'
                : 'Combines your live XP with sample classroom peers'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-700 bg-surface-1 text-xs text-slate-500">
                <tr>
                  <th className="px-6 py-3 font-semibold">#</th>
                  <th className="px-6 py-3 font-semibold">
                    {lang === 'vi' ? 'Học viên' : 'Learner'}
                  </th>
                  <th className="px-6 py-3 font-semibold">
                    {lang === 'vi' ? 'Nhóm / Lớp' : 'Group'}
                  </th>
                  <th className="px-6 py-3 text-right font-semibold">
                    {lang === 'vi' ? 'Độ chính xác' : 'Accuracy'}
                  </th>
                  <th className="px-6 py-3 text-right font-semibold">XP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {combinedLeaderboard.map((row, idx) => (
                  <tr
                    key={row.id}
                    className={row.isCurrentUser ? 'bg-cyan-50/60 font-medium' : ''}
                  >
                    <td className="px-6 py-3.5 font-mono text-xs text-slate-500 tabular-nums">
                      0{idx + 1}
                    </td>
                    <td className="px-6 py-3.5 text-slate-100">
                      <div className="flex items-center gap-2.5">
                        {row.isCurrentUser ? (
                          <UserAvatar profile={profile} size="xs" />
                        ) : (
                          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-slate-200 text-[11px] font-bold text-slate-200">
                            {row.name.slice(0, 1).toUpperCase()}
                          </span>
                        )}
                        <span>
                          {row.name}{' '}
                          {row.isCurrentUser && (
                            <span className="text-xs font-semibold text-cyan-800">
                              · {lang === 'vi' ? 'Bạn' : 'You'}
                            </span>
                          )}
                          {row.isSamplePeer && (
                            <span className="text-xs text-slate-400">
                              · {lang === 'vi' ? 'Mẫu' : 'Sample'}
                            </span>
                          )}
                        </span>
                      </div>
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-300">{row.group}</td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs text-slate-200 tabular-nums">
                      {row.accuracy}%
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono font-semibold text-cyan-800 tabular-nums">
                      {row.xp}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

