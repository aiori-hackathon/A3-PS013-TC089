import React from 'react';
import { Loader2 } from 'lucide-react';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'outline' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
  loading?: boolean;
  icon?: React.ReactNode;
}

export const Button: React.FC<ButtonProps> = ({
  children,
  variant = 'primary',
  size = 'md',
  loading = false,
  icon,
  className = '',
  disabled,
  ...props
}) => {
  const variantStyles = {
    primary:
      'bg-vig-accent text-[#0b0d08] border border-vig-accent hover:bg-vig-accent-dark hover:border-vig-accent-dark shadow-[0_10px_30px_-18px_rgba(200,250,107,0.9)]',
    secondary:
      'bg-vig-surface-alt text-vig-text-primary border border-vig-border hover:bg-vig-raised hover:border-vig-border-strong',
    danger:
      'bg-vig-danger/10 text-vig-danger border border-vig-danger/35 hover:bg-vig-danger/18 hover:border-vig-danger/55',
    outline:
      'bg-transparent text-vig-text-primary border border-vig-border hover:border-vig-border-strong hover:bg-vig-surface-alt/70',
    ghost:
      'bg-transparent text-vig-text-secondary border border-transparent hover:bg-vig-surface-alt hover:text-vig-text-primary',
  }[variant];

  const sizeStyles = {
    sm: 'h-8 px-2.5 text-[11px]',
    md: 'h-9 px-3.5 text-xs',
    lg: 'h-10 px-4 text-sm',
  }[size];

  return (
    <button
      disabled={disabled || loading}
      className={`vig-btn inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-lg font-semibold disabled:cursor-not-allowed disabled:opacity-45 disabled:shadow-none ${variantStyles} ${sizeStyles} ${className}`}
      {...props}
    >
      {loading ? (
        <Loader2 className="h-3.5 w-3.5 animate-spin" />
      ) : icon ? (
        <span className="shrink-0">{icon}</span>
      ) : null}
      {children && <span className="truncate">{children}</span>}
    </button>
  );
};
