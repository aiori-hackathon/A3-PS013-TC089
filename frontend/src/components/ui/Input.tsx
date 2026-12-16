import React from 'react';

interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string;
  helperText?: string;
  icon?: React.ReactNode;
}

export const Input: React.FC<InputProps> = ({
  label,
  error,
  helperText,
  icon,
  className = '',
  id,
  ...props
}) => {
  const inputId = id || (label ? label.toLowerCase().replace(/\s+/g, '-') : undefined);

  return (
    <div className="w-full space-y-1.5">
      {label && (
        <label htmlFor={inputId} className="field-label block">
          {label}
        </label>
      )}
      <div className="relative">
        {icon && (
          <div className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-vig-text-muted">
            {icon}
          </div>
        )}
        <input
          id={inputId}
          className={`h-9 w-full rounded-lg border bg-vig-bg/65 text-xs text-vig-text-primary outline-none transition-colors placeholder:text-vig-text-muted/70 ${
            error
              ? 'border-vig-danger/70 focus:border-vig-danger focus:ring-2 focus:ring-vig-danger/15'
              : 'border-vig-border focus:border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10'
          } ${icon ? 'pl-9 pr-3' : 'px-3'} ${className}`}
          {...props}
        />
      </div>
      {error && <p className="text-[11px] text-vig-danger">{error}</p>}
      {helperText && !error && <p className="text-[11px] text-vig-text-muted">{helperText}</p>}
    </div>
  );
};
