import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { auth, logOut, signInWithGoogle } from './lib/firebase';
import {
  deleteAnalysisRecord,
  fetchAnalysisDetail,
  fetchAnalysisHistory,
  fetchDashboardSummary,
  fetchSettings,
} from './services/api';
import type {
  AnalysisHistoryItem,
  DashboardSummary,
  EmailAnalysisResult,
  UserSettingsData,
} from './types/analysis';
import { Layout, type PageId } from './components/Layout';
import { EmailAnalyzer } from './pages/EmailAnalyzer';
import { QuickTools } from './pages/QuickTools';
import { BatchAnalysis } from './pages/BatchAnalysis';
import { HistoryOverview } from './pages/HistoryOverview';
import { ModelPerformance } from './pages/ModelPerformance';
import { Settings } from './pages/Settings';

export default function App() {
  const [activePage, setActivePage] = useState<PageId>('analyzer');
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [history, setHistory] = useState<AnalysisHistoryItem[]>([]);
  const [settings, setSettings] = useState<UserSettingsData | null>(null);
  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);
  const [inspectedResult, setInspectedResult] = useState<EmailAnalysisResult | null>(null);

  const loadWorkspaceData = useCallback(async () => {
    setDataLoading(true);
    setDataError(null);
    try {
      const [sum, items, cfg] = await Promise.all([
        fetchDashboardSummary(),
        fetchAnalysisHistory(),
        fetchSettings(),
      ]);
      setSummary(sum);
      setHistory(items);
      setSettings(cfg);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Failed to load workspace data.');
    } finally {
      setDataLoading(false);
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setAuthLoading(false);
      if (currentUser) {
        loadWorkspaceData();
      } else {
        setSummary(null);
        setHistory([]);
        setSettings(null);
        setDataError(null);
      }
    });
    return () => unsubscribe();
  }, [loadWorkspaceData]);

  const handleSignIn = async () => {
    try {
      setDataError(null);
      await signInWithGoogle();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Sign-in was cancelled or failed.');
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setSummary(null);
    setHistory([]);
    setSettings(null);
  };

  const handleOpenAnalysisById = async (id: number) => {
    try {
      const detail = await fetchAnalysisDetail(id);
      setInspectedResult(detail);
      setActivePage('analyzer');
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Could not load analysis record.');
    }
  };

  const handleDeleteAnalysis = async (id: number) => {
    try {
      await deleteAnalysisRecord(id);
      await loadWorkspaceData();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Could not delete record.');
    }
  };

  return (
    <Layout
      activePage={activePage}
      onNavigate={setActivePage}
      user={user}
      authLoading={authLoading}
      onSignIn={handleSignIn}
      onSignOut={handleSignOut}
    >
      {dataError && (
        <div role="alert" className="mb-4 bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-700">
          {dataError}
        </div>
      )}

      {activePage === 'analyzer' && (
        <EmailAnalyzer
          user={user}
          settings={settings}
          initialResult={inspectedResult}
          onAnalysisSaved={(res) => {
            setInspectedResult(res);
            loadWorkspaceData();
          }}
        />
      )}

      {activePage === 'tools' && <QuickTools user={user} />}

      {activePage === 'batch' && (
        <BatchAnalysis
          user={user}
          onSelectResult={(res) => {
            setInspectedResult(res);
            setActivePage('analyzer');
          }}
          onBatchSaved={loadWorkspaceData}
          onOpenUrlChecker={() => setActivePage('tools')}
        />
      )}

      {activePage === 'history' && (
        <HistoryOverview
          user={user}
          summary={summary}
          items={history}
          loading={dataLoading}
          onSignIn={handleSignIn}
          onOpenItem={handleOpenAnalysisById}
          onDeleteItem={handleDeleteAnalysis}
        />
      )}

      {activePage === 'models' && <ModelPerformance />}

      {activePage === 'settings' && (
        <Settings
          user={user}
          settings={settings}
          onSignIn={handleSignIn}
          onSettingsUpdated={(next) => setSettings(next)}
        />
      )}
    </Layout>
  );
}
