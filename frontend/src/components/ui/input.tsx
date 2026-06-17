import { forwardRef } from 'react'

import { cn } from '@/lib/utils'

export const Input = forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, type = 'text', ...props },
  ref,
) {
  return (
    <input
      ref={ref}
      type={type}
      className={cn(
        'flex h-11 w-full rounded-xl border border-white/10 bg-slate-950/50 px-4 text-sm text-white placeholder:text-slate-500 outline-none transition focus:border-cyanGlow/70 focus:ring-2 focus:ring-cyanGlow/20',
        className,
      )}
      {...props}
    />
  )
})
