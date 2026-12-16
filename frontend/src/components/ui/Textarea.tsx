import React from 'react';

interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  error?: string;
  helperText?: string;
}

export const Textarea: React.FC<TextareaProps> = ({
  label,
  error,
  helperText,
  className = '',
  id,
  ...props
}) => {
  const textareaId = id || (label ? label.toLowerCase().replace(/\s+/g, '-') : undefined);

  return (
    <div className="w-full space-y-1.5">
      {label && (
        <label htmlFor={textareaId} className="field-label block">
          {label}
        </label>
      )}
      <textarea
        id={textareaId}
        className={`w-full resize-y rounded-lg border bg-vig-bg/65 px-3 py-2.5 text-xs leading-relaxed text-vig-text-primary outline-none transition-colors placeholder:text-vig-text-muted/70 ${
          error
            ? 'border-vig-danger/70 focus:border-vig-danger focus:ring-2 focus:ring-vig-danger/15'
            : 'border-vig-border focus:border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10'
        } ${className}`}
        {...props}
      />
      {error && <p className="text-[11px] text-vig-danger">{error}</p>}
      {helperText && !error && <p className="text-[11px] text-vig-text-muted">{helperText}</p>}
    </div>
  );
};
