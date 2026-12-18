import { useState, type ReactNode } from 'react';
import { Menu, Shield, X } from 'lucide-react';
import type { RegionCode } from '../lib/api-types';
import { TenantRegionBadge } from './TenantRegionBadge';

export interface AppShellTab {
  id: string;
  label: string;
  description?: string;
  badge?: string;
  icon?: ReactNode;
}

export interface AppShellProps {
  tabs: readonly AppShellTab[];
  activeTab: string;
  onTabChange: (tabId: string) => void;
  region?: RegionCode;
  organizationName?: string;
  workspaceTitle?: string;
  headerActions?: ReactNode;
  sidebarFooter?: ReactNode;
  children: ReactNode;
}

export function AppShell({
  tabs,
  activeTab,
  onTabChange,
  region = 'IN-BLR1',
  organizationName = 'Privacy Workspace',
  workspaceTitle = 'Privacy Studio',
  headerActions,
  sidebarFooter,
  children,
}: AppShellProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const currentTab = tabs.find((t) => t.id === activeTab) ?? tabs[0];

  const handleSelectTab = (tabId: string) => {
    onTabChange(tabId);
    setMobileNavOpen(false);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-sidebar text-slate-100">
      <div className="flex items-center justify-between border-b border-sidebar-border px-4 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent text-white">
            <Shield className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <p className="text-sm font-semibold tracking-tight text-white">
              {workspaceTitle}
            </p>
            <p className="text-[11px] text-slate-400">Zero-Trust Sanitization</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          className="rounded-lg p-1 text-slate-400 hover:bg-sidebar-hover hover:text-white lg:hidden"
          aria-label="Close navigation menu"
        >
          <X className="h-5 w-5" aria-hidden="true" />
        </button>
      </div>

      <div className="px-4 pt-4">
        <TenantRegionBadge
          region={region}
          organizationName={organizationName}
          variant="dark"
          className="w-full justify-between"
        />
      </div>

      <nav aria-label="Primary navigation" className="mt-5 flex-1 space-y-1 px-3">
        <p className="px-2 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          Workstation
        </p>
        {tabs.map((tab) => {
          const isActive = tab.id === activeTab;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => handleSelectTab(tab.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-accent text-white shadow-xs'
                  : 'text-slate-300 hover:bg-sidebar-hover hover:text-white'
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                {tab.icon ? (
                  <span className="shrink-0" aria-hidden="true">
                    {tab.icon}
                  </span>
                ) : null}
                <span className="truncate">{tab.label}</span>
              </span>
              {tab.badge ? (
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                    isActive
                      ? 'bg-white/20 text-white'
                      : 'bg-slate-800 text-slate-300'
                  }`}
                >
                  {tab.badge}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>

      {sidebarFooter ? (
        <div className="border-t border-sidebar-border p-4">{sidebarFooter}</div>
      ) : null}
    </div>
  );

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      {/* Desktop Sidebar (#0F172A) */}
      <aside className="hidden w-68 shrink-0 border-r border-sidebar-border lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen ? (
        <div className="fixed inset-0 z-40 flex lg:hidden" role="dialog" aria-modal="true">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-50 w-72 max-w-[85vw]">{sidebarContent}</aside>
        </div>
      ) : null}

      {/* Main Canvas (#F8FAFC) */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface/95 px-4 py-3 backdrop-blur-xs sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="inline-flex items-center justify-center rounded-lg border border-border bg-surface p-2 text-ink-secondary hover:bg-surface-muted lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>

            <div>
              <h1 className="text-base font-semibold text-ink sm:text-lg">
                {currentTab?.label ?? workspaceTitle}
              </h1>
              {currentTab?.description ? (
                <p className="text-xs text-ink-muted">{currentTab.description}</p>
              ) : null}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <TenantRegionBadge region={region} variant="light" />
            {headerActions}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
