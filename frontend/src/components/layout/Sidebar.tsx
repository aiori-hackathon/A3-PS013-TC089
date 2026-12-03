import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  FolderOpen,
  Database,
  Upload,
  Radio,
  Clock,
  ShieldCheck,
  AlertTriangle,
  Bot,
  FileText,
  BarChart3,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
}

const navItems = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, section: 'CASEWORK' },
  { to: '/investigations', label: 'Investigations', icon: FolderOpen, section: 'CASEWORK' },
  { to: '/evidence', label: 'Evidence', icon: Database, section: 'CASEWORK' },
  { to: '/ingestion', label: 'Log Ingestion', icon: Upload, section: 'CASEWORK' },
  { to: '/live', label: 'Live Feed', icon: Radio, section: 'INTELLIGENCE' },
  { to: '/timeline', label: 'Timeline', icon: Clock, section: 'INTELLIGENCE' },
  { to: '/integrity', label: 'Integrity', icon: ShieldCheck, section: 'INTELLIGENCE' },
  { to: '/analysis', label: 'Analysis', icon: AlertTriangle, section: 'INTELLIGENCE' },
  { to: '/assistant', label: 'AI Assistant', icon: Bot, section: 'INTELLIGENCE' },
  { to: '/reports', label: 'Reports', icon: FileText, section: 'OUTPUT' },
  { to: '/triage', label: 'Triage', icon: BarChart3, section: 'OUTPUT' },
];

export const Sidebar: React.FC<SidebarProps> = ({ collapsed, onToggleCollapse }) => {
  return (
    <aside
      className={`fixed top-0 left-0 h-screen z-30 flex flex-col justify-between bg-[#0d1117] border-r border-[#1e293b] transition-all duration-200 select-none ${
        collapsed ? 'w-16' : 'w-60'
      }`}
    >
      <div>
        <div className="h-16 flex items-center justify-between px-4 border-b border-[#1e293b]">
          <div className="flex items-center gap-3 overflow-hidden">
            <div className="p-2 rounded bg-sky-950/70 text-sky-400 border border-sky-800/40 shrink-0 shadow-sm shadow-sky-900/20">
              <Shield className="w-5 h-5 text-sky-400" />
            </div>
            {!collapsed && (
              <div className="truncate">
                <span className="font-bold text-base tracking-widest text-slate-100 font-mono">
                  VIGILANCE
                </span>
                <span className="block text-[10px] uppercase font-mono tracking-wider text-sky-400">
                  Forensics Suite
                </span>
              </div>
            )}
          </div>
          <button
            onClick={onToggleCollapse}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1.5 rounded text-slate-400 hover:text-slate-200 hover:bg-[#1a2235] transition-colors"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="p-2 space-y-1 mt-2">
          {navItems.map((item, index) => {
            const Icon = item.icon;
            const showSection = !collapsed && item.section !== navItems[index - 1]?.section;
            return (
              <React.Fragment key={item.to}>
                {showSection && (
                  <div className="px-3 pt-4 pb-1 text-[10px] font-mono uppercase tracking-[0.18em] text-slate-600">
                    {item.section}
                  </div>
                )}
                <NavLink
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-all group ${
                      isActive
                        ? 'bg-sky-950/80 text-sky-400 border border-sky-800/50 shadow-sm shadow-sky-950/40'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-[#161f30]'
                    }`
                  }
                >
                  <Icon className="w-4 h-4 shrink-0 transition-transform group-hover:scale-105" />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </NavLink>
              </React.Fragment>
            );
          })}
        </nav>
      </div>
    </aside>
  );
};
