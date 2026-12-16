import React from 'react';

interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  options?: SelectOption[];
  error?: string;
  helperText?: string;
}

export const Select: React.FC<SelectProps> = ({
  label,
  options,
  error,
  helperText,
  className = '',
  id,
  children,
  ...props
}) => {
  const selectId = id || (label ? label.toLowerCase().replace(/\s+/g, '-') : undefined);

  return (
    <div className="w-full space-y-1.5">
      {label && (
        <label htmlFor={selectId} className="field-label block">
          {label}
        </label>
      )}
      <select
        id={selectId}
        className={`h-9 w-full cursor-pointer rounded-lg border bg-vig-bg/65 px-3 text-xs text-vig-text-primary outline-none transition-colors ${
          error
            ? 'border-vig-danger/70 focus:border-vig-danger'
            : 'border-vig-border focus:border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10'
        } ${className}`}
        {...props}
      >
        {options
          ? options.map((opt) => (
              <option key={opt.value} value={opt.value} disabled={opt.disabled} className="bg-vig-surface text-vig-text-primary">
                {opt.label}
              </option>
            ))
          : children}
      </select>
      {error && <p className="text-[11px] text-vig-danger">{error}</p>}
      {helperText && !error && <p className="text-[11px] text-vig-text-muted">{helperText}</p>}
    </div>
  );
};
