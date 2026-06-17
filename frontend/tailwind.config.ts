import type { Config } from 'tailwindcss'

export default {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: '#06101d',
        panel: '#0c1728',
        panelSoft: '#102033',
        line: '#1d3557',
        cyanGlow: '#38bdf8',
        mint: '#34d399',
        warn: '#f59e0b',
        danger: '#f43f5e',
      },
      boxShadow: {
        glass: '0 20px 60px rgba(15, 23, 42, 0.45)',
        glow: '0 0 0 1px rgba(56, 189, 248, 0.15), 0 20px 70px rgba(56, 189, 248, 0.12)',
      },
      backgroundImage: {
        'cyber-grid': 'radial-gradient(circle at top, rgba(56,189,248,0.14), transparent 30%), linear-gradient(135deg, rgba(15,23,42,1), rgba(6,16,29,1))',
      },
      keyframes: {
        float: {
          '0%, 100%': { transform: 'translateY(0px)' },
          '50%': { transform: 'translateY(-8px)' },
        },
        glowPulse: {
          '0%, 100%': { opacity: '0.65' },
          '50%': { opacity: '1' },
        },
      },
      animation: {
        float: 'float 6s ease-in-out infinite',
        glowPulse: 'glowPulse 3s ease-in-out infinite',
      },
    },
  },
  plugins: [],
} satisfies Config
