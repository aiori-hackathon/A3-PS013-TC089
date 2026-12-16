import React from 'react';

interface TableProps extends React.TableHTMLAttributes<HTMLTableElement> {
  children: React.ReactNode;
  className?: string;
}

export const Table: React.FC<TableProps> = ({ children, className = '', ...props }) => (
  <div className="w-full overflow-hidden rounded-xl border border-vig-border bg-vig-surface/55">
    <div className="overflow-x-auto">
      <table className={`w-full min-w-full border-collapse text-left text-xs ${className}`} {...props}>
        {children}
      </table>
    </div>
  </div>
);

export const TableHeader: React.FC<React.HTMLAttributes<HTMLTableSectionElement>> = ({
  children,
  className = '',
  ...props
}) => (
  <thead className={`border-b border-vig-border bg-vig-bg/70 text-vig-text-muted ${className}`} {...props}>
    {children}
  </thead>
);

export const TableBody: React.FC<React.HTMLAttributes<HTMLTableSectionElement>> = ({
  children,
  className = '',
  ...props
}) => (
  <tbody className={`divide-y divide-vig-border/80 ${className}`} {...props}>
    {children}
  </tbody>
);

export const TableRow: React.FC<React.HTMLAttributes<HTMLTableRowElement>> = ({
  children,
  className = '',
  ...props
}) => (
  <tr
    className={`group border-b border-vig-border/60 transition-colors last:border-0 hover:bg-vig-accent/[0.045] ${className}`}
    {...props}
  >
    {children}
  </tr>
);

export const TableHead: React.FC<React.ThHTMLAttributes<HTMLTableCellElement>> = ({
  children,
  className = '',
  ...props
}) => (
  <th className={`whitespace-nowrap px-3.5 py-3 font-mono text-[9px] font-medium uppercase tracking-[0.1em] ${className}`} {...props}>
    {children}
  </th>
);

export const TableCell: React.FC<React.TdHTMLAttributes<HTMLTableCellElement>> = ({
  children,
  className = '',
  ...props
}) => (
  <td className={`px-3.5 py-3 align-middle text-vig-text-secondary ${className}`} {...props}>
    {children}
  </td>
);
