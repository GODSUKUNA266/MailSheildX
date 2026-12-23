import { useState, type ReactNode } from 'react';
import { LogIn, LogOut, Menu, Settings, Shield, X } from 'lucide-react';
import type { User } from 'firebase/auth';

export type PageId = 'analyzer' | 'tools' | 'batch' | 'history' | 'models' | 'settings';

const NAV_ITEMS: Array<{ id: PageId; label: string }> = [
  { id: 'analyzer', label: 'Analyze' },
  { id: 'tools', label: 'Tools' },
  { id: 'batch', label: 'Batch' },
  { id: 'history', label: 'History' },
  { id: 'models', label: 'Models' },
];

interface LayoutProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  user: User | null;
  authLoading: boolean;
  onSignIn: () => void;
  onSignOut: () => void;
  children: ReactNode;
}

export function Layout({
  activePage,
  onNavigate,
  user,
  authLoading,
  onSignIn,
  onSignOut,
  children,
}: LayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleNav = (id: PageId) => {
    onNavigate(id);
    setMobileMenuOpen(false);
  };

  return (
    <div className="liquid-scene text-slate-900 flex flex-col">
      {/* Ambient drifting light orbs refracted by liquid glass surfaces */}
      <div className="liquid-orb liquid-orb-1" aria-hidden="true" />
      <div className="liquid-orb liquid-orb-2" aria-hidden="true" />
      <div className="liquid-orb liquid-orb-3" aria-hidden="true" />

      <header className="glass-header sticky top-0 z-30 h-16">
        <div className="max-w-6xl mx-auto h-full px-5 sm:px-8 flex items-center justify-between gap-6">
          {/* Zone 1: Brand wordmark with sculpted 3D glass emblem */}
          <button
            type="button"
            onClick={() => handleNav('analyzer')}
            className="flex items-center gap-2.5 font-display font-bold text-[15px] tracking-tight text-slate-900 whitespace-nowrap shrink-0 group"
          >
            <span
              className="inline-flex items-center justify-center w-8 h-8 rounded-xl text-white transition-transform duration-200 group-hover:scale-105"
              style={{
                background: 'linear-gradient(150deg, #334155 0%, #1e293b 50%, #0f172a 100%)',
                boxShadow:
                  '0 6px 14px -4px rgba(15,23,42,0.45), inset 0 1px 0 rgba(255,255,255,0.34)',
              }}
            >
              <Shield className="w-4 h-4" aria-hidden="true" />
            </span>
            <span>MailSheildX</span>
          </button>

          {/* Zone 2: Floating liquid glass segmented navigation */}
          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-1 p-1 rounded-full glass-segmented"
          >
            {NAV_ITEMS.map((item) => {
              const active = activePage === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNav(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`px-4 py-1.5 rounded-full text-[13px] transition-all duration-200 whitespace-nowrap shrink-0 ${
                    active
                      ? 'glass-tab-active font-semibold'
                      : 'text-slate-600 hover:text-slate-900 font-medium hover:bg-white/40'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Settings & account */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => handleNav('settings')}
              aria-label="Settings"
              className={`p-2 rounded-full transition-all duration-150 ${
                activePage === 'settings'
                  ? 'glass-tab-active text-blue-700'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white/60'
              }`}
            >
              <Settings className="w-4 h-4" aria-hidden="true" />
            </button>

            {user ? (
              <button
                type="button"
                onClick={onSignOut}
                className="hidden sm:inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-full glass-btn-ghost text-slate-700 whitespace-nowrap"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign out</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={authLoading}
                onClick={onSignIn}
                className="hidden sm:inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-full glass-btn-dark whitespace-nowrap disabled:opacity-50"
              >
                <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign in</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle menu"
              className="md:hidden p-2 rounded-full text-slate-600 hover:text-slate-900 hover:bg-white/60"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile frosted dropdown */}
        {mobileMenuOpen && (
          <div className="md:hidden glass-panel border-t-0 rounded-b-2xl mx-3 mt-1 px-4 py-3 space-y-1">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                className={`w-full text-left px-3 py-2 rounded-xl text-sm transition-colors ${
                  activePage === item.id
                    ? 'glass-tab-active font-semibold'
                    : 'text-slate-600 hover:bg-white/60 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            ))}
            <div className="pt-2 border-t glass-divider">
              {user ? (
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onSignOut();
                  }}
                  className="w-full text-left px-3 py-2 text-sm text-slate-700 hover:bg-white/60 rounded-xl"
                >
                  Sign out ({user.email})
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onSignIn();
                  }}
                  className="w-full text-left px-3 py-2 text-sm text-blue-700 font-semibold hover:bg-blue-50/70 rounded-xl"
                >
                  Sign in with Google
                </button>
              )}
            </div>
          </div>
        )}
      </header>

      <main className="relative z-10 flex-1 max-w-6xl w-full mx-auto px-5 sm:px-8 py-9 sm:py-10">
        {children}
      </main>

      <footer className="relative z-10 glass-footer py-5">
        <div className="max-w-6xl mx-auto px-5 sm:px-8 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
          <span className="font-semibold text-slate-800">MailSheildX</span>
          <span>Email threat detection and independent AI-writing analysis</span>
        </div>
      </footer>
    </div>
  );
}
