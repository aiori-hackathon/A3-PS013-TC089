import React, { useEffect } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  AlertTriangle,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Clock,
  Database,
  FileText,
  FolderOpen,
  LayoutDashboard,
  Radio,
  Settings,
  Shield,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';

interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

const navGroups = [
  {
    label: 'Workspace',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard },
      { to: '/investigations', label: 'Cases', icon: FolderOpen },
      { to: '/evidence', label: 'Evidence', icon: Database },
      { to: '/ingestion', label: 'Intake', icon: Upload },
    ],
  },
  {
    label: 'Investigate',
    items: [
      { to: '/timeline', label: 'Timeline', icon: Clock },
      { to: '/analysis', label: 'Detections', icon: AlertTriangle },
      { to: '/live', label: 'Live sources', icon: Radio },
    ],
  },
  {
    label: 'Assurance',
    items: [
      { to: '/integrity', label: 'Integrity', icon: ShieldCheck },
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/triage', label: 'Triage comparison', icon: BarChart3 },
    ],
  },
  {
    label: 'Configure',
    items: [
      { to: '/alert-parameters', label: 'Detection rules', icon: ShieldCheck },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
}) => {
  const location = useLocation();

  useEffect(() => {
    onCloseMobile();
  }, [location.pathname, onCloseMobile]);

  return (
    <>
      <div
        className={`fixed inset-0 z-30 bg-black/65 backdrop-blur-sm transition-opacity lg:hidden ${
          mobileOpen ? 'opacity-100' : 'pointer-events-none opacity-0'
        }`}
        onClick={onCloseMobile}
        aria-hidden="true"
      />
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[280px] flex-col border-r border-vig-border bg-vig-surface/95 backdrop-blur-xl transition-[transform,width] duration-200 lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        } ${collapsed ? 'lg:w-[76px]' : 'lg:w-[260px]'}`}
      >
        <div className={`flex h-16 shrink-0 items-center border-b border-vig-border px-4 ${collapsed ? 'lg:justify-center lg:px-0' : 'justify-between'}`}>
          <div className="flex min-w-0 items-center gap-3">
            <div className="relative grid h-9 w-9 shrink-0 place-items-center overflow-hidden rounded-lg border border-vig-accent/30 bg-vig-accent/10 text-vig-accent">
              <span className="absolute inset-x-1 top-1 h-px bg-vig-accent/40" />
              <Shield className="h-[18px] w-[18px]" strokeWidth={1.7} />
            </div>
            <div className={`min-w-0 ${collapsed ? 'lg:hidden' : ''}`}>
              <div className="truncate text-[13px] font-semibold tracking-[0.14em] text-vig-text-primary">
                VIGILANCE
              </div>
              <div className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.16em] text-vig-text-muted">
                Forensic operations
              </div>
            </div>
          </div>
          <button
            onClick={onCloseMobile}
            className="grid h-8 w-8 place-items-center rounded-lg text-vig-text-muted hover:bg-vig-surface-alt hover:text-vig-text-primary lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="scroll-shadow flex-1 overflow-y-auto px-2.5 py-4">
          {navGroups.map((group) => (
            <div key={group.label} className="mb-5 last:mb-0">
              <div className={`mb-1.5 px-2.5 font-mono text-[9px] uppercase tracking-[0.16em] text-vig-text-muted/80 ${collapsed ? 'lg:hidden' : ''}`}>
                {group.label}
              </div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    title={collapsed ? item.label : undefined}
                    className={({ isActive }) =>
                      `nav-item group mb-0.5 flex items-center gap-3 rounded-lg px-2.5 py-2 text-[13px] transition-colors ${
                        isActive
                          ? 'nav-item-active bg-vig-accent/[0.075] text-vig-text-primary'
                          : 'text-vig-text-secondary hover:bg-vig-surface-alt/80 hover:text-vig-text-primary'
                      } ${collapsed ? 'lg:justify-center lg:px-0' : ''}`
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-vig-accent' : 'text-vig-text-muted group-hover:text-vig-text-secondary'}`} strokeWidth={1.7} />
                        <span className={`truncate ${collapsed ? 'lg:hidden' : ''}`}>{item.label}</span>
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="shrink-0 border-t border-vig-border p-2.5">
          <div className={`mb-2 flex items-center gap-2.5 rounded-lg border border-vig-border bg-vig-bg/45 px-2.5 py-2.5 ${collapsed ? 'lg:justify-center lg:px-0' : ''}`}>
            <span className="signal-dot shrink-0" />
            <div className={`min-w-0 ${collapsed ? 'lg:hidden' : ''}`}>
              <div className="text-[11px] font-medium text-vig-text-secondary">Workspace ready</div>
              <div className="truncate font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">Local evidence store</div>
            </div>
          </div>
          <button
            onClick={onToggleCollapse}
            className={`hidden w-full items-center rounded-lg px-2.5 py-2 text-[11px] text-vig-text-muted transition-colors hover:bg-vig-surface-alt hover:text-vig-text-primary lg:flex ${
              collapsed ? 'justify-center' : 'justify-between'
            }`}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4" />
            ) : (
              <>
                <span>Collapse</span>
                <ChevronLeft className="h-4 w-4" />
              </>
            )}
          </button>
        </div>
      </aside>
    </>
  );
};
