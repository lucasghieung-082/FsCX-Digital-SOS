import { Routes, Route, Navigate, Link } from 'react-router-dom';
import { LinkChecker } from './components/LinkChecker';
import { FileScanner } from './components/FileScanner';
import { PasswordChecker } from './components/PasswordChecker';
import { IpChecker } from './components/IpChecker';
import { QrScanner } from './components/QrScanner';
import { EmailPhishingChecker } from './components/EmailPhishingChecker';
import { PasswordGeneratorPage } from './components/PasswordGeneratorPage';
import { HomePage } from './components/HomePage';
import { NewsPage } from './components/NewsPage';
import { AboutPage } from './components/AboutPage';
import { ForWhoPage } from './components/ForWhoPage';
import { HowItWorksPage } from './components/HowItWorksPage';
import { FaqPage } from './components/FaqPage';
import { AdminThreatIntelPage } from './components/AdminThreatIntelPage';
import { CommunityReportsPage } from './components/CommunityReportsPage';
import { CommunityReportPage } from './components/CommunityReportPage';
import { Navbar } from './components/Navbar';
import { Footer } from './components/Footer';

import { LiquidHolographicBackground } from './components/LiquidHolographicBackground';
import { MouseGlow } from './components/MouseGlow';

function Layout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-[#020B16] text-white">
      <LiquidHolographicBackground />
      <MouseGlow />
      <div className="fixed inset-0 z-[1] pointer-events-none bg-gradient-to-b from-slate-950/40 via-slate-950/55 to-slate-950/70" />
      <div className="relative z-10">
        <Navbar />
        <main className="px-6 py-8">{children}</main>
        <Footer />
      </div>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Layout><HomePage /></Layout>} />
      <Route path="/tools" element={<Navigate to="/#security-tools" replace />} />
      <Route path="/tools/url-checker" element={<Layout><section className="space-y-6 bg-gradient-to-br from-orange-900/20 to-slate-900 p-6 rounded-2xl"><p className="text-white/70">Phân tích liên kết để phát hiện dấu hiệu lừa đảo.</p><LinkChecker lang="vi" ageAudience="middle" onChangeAudience={()=>{}} onReportGenerated={()=>{}} /></section></Layout>} />
      <Route path="/tools/file-scanner" element={<Layout><FileScanner /></Layout>} />
      <Route path="/tools/password-checker" element={<Layout><PasswordChecker /></Layout>} />
      <Route path="/tools/password-generator" element={<Layout><PasswordGeneratorPage /></Layout>} />
      <Route path="/tools/ip-checker" element={<Layout><IpChecker /></Layout>} />
      <Route path="/tools/email-checker" element={<Layout><EmailPhishingChecker /></Layout>} />
      <Route path="/tools/qr-scanner" element={<Layout><QrScanner /></Layout>} />
      <Route path="/knowledge" element={<Navigate to="/news" replace />} />
      <Route path="/knowledge/*" element={<Navigate to="/news" replace />} />
      <Route path="/how-it-works" element={<Layout><HowItWorksPage /></Layout>} />
      <Route path="/for-whom" element={<Layout><ForWhoPage /></Layout>} />
      <Route path="/for-who" element={<Layout><ForWhoPage /></Layout>} />
      <Route path="/faq" element={<Layout><FaqPage /></Layout>} />
      <Route path="/about" element={<Layout><AboutPage /></Layout>} />
      <Route path="/community/reports" element={<Layout><CommunityReportsPage /></Layout>} />
      <Route path="/community/report" element={<Layout><CommunityReportPage /></Layout>} />
      <Route path="/admin/threat-intelligence" element={<Layout><AdminThreatIntelPage /></Layout>} />
      <Route path="/news" element={<Layout><NewsPage /></Layout>} />
    </Routes>
  );
}
