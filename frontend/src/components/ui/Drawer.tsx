import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

interface DrawerProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  width?: 'md' | 'lg';
}

export const Drawer: React.FC<DrawerProps> = ({
  isOpen,
  onClose,
  title,
  description,
  children,
  footer,
  width = 'md',
}) => {
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    if (isOpen) {
      document.body.style.overflow = 'hidden';
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return createPortal(
    <div className="fixed inset-0 z-[80]">
      <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={`animate-drawer absolute inset-y-0 right-0 flex w-full flex-col border-l border-vig-border bg-vig-surface shadow-[-40px_0_120px_-50px_rgba(0,0,0,0.95)] ${
          width === 'lg' ? 'sm:max-w-2xl' : 'sm:max-w-xl'
        }`}
      >
        <div className="flex shrink-0 items-start justify-between gap-4 border-b border-vig-border px-4 py-4">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-vig-text-primary">{title}</h3>
            {description && <p className="mt-1 text-xs leading-relaxed text-vig-text-muted">{description}</p>}
          </div>
          <button
            onClick={onClose}
            className="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-vig-text-muted transition-colors hover:bg-vig-surface-alt hover:text-vig-text-primary"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">{children}</div>
        {footer && <div className="shrink-0 border-t border-vig-border bg-vig-bg/40 px-4 py-3">{footer}</div>}
      </aside>
    </div>,
    document.body
  );
};
