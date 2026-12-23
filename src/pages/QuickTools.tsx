import { useState } from 'react';
import type { User } from 'firebase/auth';
import { UrlScanner } from './UrlScanner';
import { AuthAnalysis } from './AuthAnalysis';
import { AiWritingAnalysis } from './AiWritingAnalysis';

type ToolTab = 'url' | 'auth' | 'writing';

interface QuickToolsProps {
  user: User | null;
}

export function QuickTools({ user }: QuickToolsProps) {
  const [tab, setTab] = useState<ToolTab>('url');

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b glass-divider pb-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[30px] font-display font-semibold tracking-tight text-slate-900">
            Security Tools
          </h1>
          <p className="text-sm text-slate-600">
            Run focused checks on links, email headers, or writing style.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 glass-segmented rounded-full self-start">
          {([
            { id: 'url', label: 'URL Checker' },
            { id: 'auth', label: 'Header Check' },
            { id: 'writing', label: 'AI Writing' },
          ] as Array<{ id: ToolTab; label: string }>).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-3.5 py-1.5 text-xs rounded-full transition-all whitespace-nowrap ${
                tab === item.id
                  ? 'glass-tab-active font-semibold'
                  : 'text-slate-600 hover:text-slate-900 font-medium hover:bg-white/40'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'url' && <UrlScanner user={user} />}
      {tab === 'auth' && <AuthAnalysis user={user} />}
      {tab === 'writing' && <AiWritingAnalysis />}
    </div>
  );
}
