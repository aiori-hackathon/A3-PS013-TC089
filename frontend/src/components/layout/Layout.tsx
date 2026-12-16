import React, { useCallback, useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';
import { CommandPalette } from '../ui/CommandPalette';
import { useInvestigations } from '../../hooks/useInvestigations';

export const Layout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const location = useLocation();
  const {
    investigations,
    activeInvestigationId,
    selectActiveInvestigation,
    loading,
  } = useInvestigations();

  const closeMobile = useCallback(() => setMobileOpen(false), []);

  useEffect(() => {
    const handleShortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', handleShortcut);
    return () => window.removeEventListener('keydown', handleShortcut);
  }, []);

  return (
    <div className="relative min-h-screen bg-transparent text-vig-text-primary">
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: 'rgba(13, 15, 19, 0.98)',
            color: '#f4f6f9',
            border: '1px solid #2a303b',
            borderRadius: '10px',
            fontSize: '12px',
            boxShadow: '0 24px 70px -30px rgba(0,0,0,0.95)',
          },
          success: {
            iconTheme: { primary: '#c8fa6b', secondary: '#0d0f13' },
          },
          error: {
            iconTheme: { primary: '#ff6b81', secondary: '#0d0f13' },
          },
        }}
      />

      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onToggleCollapse={() => setCollapsed((value) => !value)}
        onCloseMobile={closeMobile}
      />

      <TopBar
        collapsed={collapsed}
        onOpenMenu={() => setMobileOpen(true)}
        onOpenCommand={() => setCommandOpen(true)}
        investigations={investigations}
        activeInvestigationId={activeInvestigationId}
        onSelectInvestigation={selectActiveInvestigation}
        loading={loading}
      />

      <CommandPalette
        isOpen={commandOpen}
        onClose={() => setCommandOpen(false)}
        investigations={investigations}
        onSelectCase={selectActiveInvestigation}
      />

      <main
        className={`relative z-10 min-h-screen pt-16 transition-[margin] duration-200 ${
          collapsed ? 'lg:ml-[76px]' : 'lg:ml-[260px]'
        }`}
      >
        <div className="mx-auto flex min-h-[calc(100dvh-4rem)] w-full max-w-[1600px] flex-col px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          <div key={location.pathname} className="animate-page flex flex-1 flex-col">
            <Outlet />
          </div>
        </div>
      </main>
    </div>
  );
};

export default Layout;
