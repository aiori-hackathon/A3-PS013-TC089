import React, { useState } from 'react';
import { ArrowRight, Eye, EyeOff, Fingerprint, LockKeyhole, ShieldCheck } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(email.trim(), password);
    } catch {
      setError('That email and password do not match this workspace.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="relative min-h-screen overflow-hidden bg-vig-bg text-vig-text-primary lg:grid lg:grid-cols-[minmax(0,1.12fr)_minmax(430px,0.88fr)]">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-vig-accent/50 to-transparent" />

      <section className="relative hidden overflow-hidden border-r border-vig-border px-10 py-10 lg:flex lg:flex-col lg:justify-between xl:px-16 xl:py-14">
        <div className="absolute inset-x-10 top-24 h-px bg-vig-border xl:inset-x-16" />
        <div className="absolute inset-y-0 left-1/2 w-px bg-vig-border/50" />
        <div className="absolute -bottom-20 right-0 h-72 w-72 rounded-full border border-vig-accent/15" />
        <div className="absolute bottom-10 right-16 h-40 w-40 rounded-full border border-vig-success/15" />
        <div className="absolute bottom-16 right-24 h-20 w-20 rounded-full bg-vig-accent/[0.035] blur-2xl" />

        <div className="relative flex items-center gap-3">
          <span className="grid h-10 w-10 place-items-center rounded-xl border border-vig-accent/55 bg-vig-accent/[0.07] text-vig-accent">
            <ShieldCheck className="h-5 w-5" strokeWidth={1.7} />
          </span>
          <div>
            <div className="display-title text-2xl leading-none">Vigilance</div>
            <div className="mono-label mt-1.5">Forensic workspace</div>
          </div>
        </div>

        <div className="relative max-w-xl pb-8">
          <p className="mono-label mb-6">A shared room for careful work</p>
          <h1 className="display-title text-5xl leading-[1.02] text-vig-text-primary xl:text-6xl">
            Every finding needs a name behind it.
          </h1>
          <p className="mt-6 max-w-md text-base leading-7 text-vig-text-secondary">
            Sign in to keep casework, evidence, and review decisions attached to the person who made them.
          </p>

          <div className="mt-12 max-w-md border-y border-vig-border">
            {[
              ['Session', 'Named investigator access'],
              ['Evidence', 'Sealed with a signed manifest'],
              ['Review', 'Timeline, alerts, and triage in one record'],
            ].map(([label, detail]) => (
              <div key={label} className="flex items-baseline justify-between gap-6 border-b border-vig-border py-3.5 last:border-b-0">
                <span className="font-mono text-[10px] text-vig-text-muted">{label}</span>
                <span className="text-right text-xs text-vig-text-secondary">{detail}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="relative flex items-center gap-2 font-mono text-[10px] text-vig-text-muted">
          <Fingerprint className="h-4 w-4 text-vig-success" />
          Sessions expire automatically. Evidence access remains in the audit record.
        </div>
      </section>

      <section className="flex min-h-screen items-center justify-center px-5 py-10 sm:px-10">
        <div className="w-full max-w-[390px]">
          <div className="mb-10 flex items-center gap-3 lg:hidden">
            <span className="grid h-9 w-9 place-items-center rounded-lg border border-vig-accent/55 bg-vig-accent/[0.07] text-vig-accent">
              <ShieldCheck className="h-4 w-4" strokeWidth={1.7} />
            </span>
            <div>
              <div className="display-title text-xl leading-none">Vigilance</div>
              <div className="mono-label mt-1">Forensic workspace</div>
            </div>
          </div>

          <div className="mb-8">
            <div className="mb-4 grid h-10 w-10 place-items-center rounded-xl border border-vig-border bg-vig-surface-alt text-vig-accent">
              <LockKeyhole className="h-4 w-4" strokeWidth={1.8} />
            </div>
            <h2 className="display-title text-3xl text-vig-text-primary">Open the case file</h2>
            <p className="mt-2 text-sm leading-6 text-vig-text-secondary">
              Use the credentials issued by your workspace lead.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              id="email"
              type="email"
              label="Investigator email"
              autoComplete="username"
              required
              autoFocus
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="name@investigation.local"
              className="py-3"
            />

            <div>
              <label htmlFor="password" className="field-label mb-1.5 block">
                Password
              </label>
              <div className="relative">
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  className="w-full rounded-lg border border-vig-border bg-vig-bg/65 px-3 py-3 pr-11 text-sm text-vig-text-primary outline-none transition-colors placeholder:text-vig-text-muted/70 focus:border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10"
                  placeholder="Enter your workspace password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((visible) => !visible)}
                  className="absolute inset-y-0 right-0 grid w-11 place-items-center text-vig-text-muted transition-colors hover:text-vig-text-primary"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && (
              <p role="alert" className="rounded-lg border border-vig-danger/25 bg-vig-danger/[0.06] px-3 py-2.5 text-xs text-vig-danger">
                {error}
              </p>
            )}

            <Button type="submit" loading={submitting} className="w-full py-3" icon={!submitting ? <ArrowRight className="h-4 w-4" /> : undefined}>
              {submitting ? 'Opening workspace…' : 'Open workspace'}
            </Button>
          </form>

          <p className="mt-8 border-t border-vig-border pt-6 text-[11px] leading-5 text-vig-text-muted">
            Access is managed by your workspace lead. If you need an account, ask them to add you to the workspace before your next shift.
          </p>
        </div>
      </section>
    </main>
  );
};

export default LoginPage;
