import { cn } from '@/lib/utils'

const classes: Record<string, string> = {
  critical: 'bg-danger/20 text-danger border-danger/30',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  low: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
  secure: 'bg-cyanGlow/20 text-cyanGlow border-cyanGlow/30',
  default: 'bg-slate-700/50 text-slate-200 border-slate-600',
}

export function Badge({ className, severity, children }: { className?: string; severity?: string; children: React.ReactNode }) {
  return (
    <span className={cn('inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-medium uppercase tracking-wide', classes[severity ?? 'default'], className)}>
      {children}
    </span>
  )
}
