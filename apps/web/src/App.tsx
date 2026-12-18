import { useState } from 'react';
import { FileSearch, ShieldCheck } from 'lucide-react';
import {
  AppShell,
  QuotaMeterBar,
  RiskBadge,
  type AppShellTab,
} from './components';
import type { WorkspaceTabId } from './lib/api-types';
import { LeakInspectorPage } from './features/leak-inspector';
import { ReviewWorkspacePage } from './features/review';

const WORKSPACE_TABS: readonly AppShellTab[] = [
  {
    id: 'leak-inspector',
    label: 'Hidden-Leak Inspector',
    description:
      '100% browser-only PDF, DOCX, and XLSX metadata & hidden-content scanner',
    badge: 'Local',
    icon: <FileSearch className="h-4 w-4" />,
  },
  {
    id: 'review',
    label: '3-Pane Review Studio',
    description:
      'Human-in-the-loop PII review, bounding-box masking, and forensic export',
    badge: 'MVP',
    icon: <ShieldCheck className="h-4 w-4" />,
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTabId>('leak-inspector');

  const handleTabChange = (tabId: string) => {
    if (tabId === 'leak-inspector' || tabId === 'review') {
      setActiveTab(tabId);
    }
  };

  return (
    <AppShell
      tabs={WORKSPACE_TABS}
      activeTab={activeTab}
      onTabChange={handleTabChange}
      region="IN-BLR1"
      organizationName="India Workspace"
      workspaceTitle="Privacy Studio"
      headerActions={
        <div className="flex items-center gap-2">
          <RiskBadge severity="low" label="Zero-PII Telemetry" size="md" />
          <div className="hidden items-center rounded-lg border border-border bg-surface-muted p-0.5 sm:inline-flex">
            {WORKSPACE_TABS.map((tab) => {
              const selected = tab.id === activeTab;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => handleTabChange(tab.id)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    selected
                      ? 'bg-surface text-ink shadow-xs'
                      : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>
      }
      sidebarFooter={
        <div className="space-y-3">
          <QuotaMeterBar
            label="Monthly Document Quota"
            used={18}
            limit={100}
            unit="docs"
            periodHint="24h ephemeral TTL purge active"
            variant="dark"
          />
        </div>
      }
    >
      {activeTab === 'leak-inspector' ? (
        <LeakInspectorPage />
      ) : (
        <ReviewWorkspacePage />
      )}
    </AppShell>
  );
}

export default App;
