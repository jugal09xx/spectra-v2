import type { Config } from 'tailwindcss'

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        'mirai-pink': '#EB315F',
        'mirai-pink-hover': '#D02750',
        'mirai-black': '#231F20',
        'mirai-magenta': '#C8438F',
        'mirai-violet': '#A34997',
        'mirai-purple': '#8D4C9E',
        bg: '#0d0f14',
        panel: '#131720',
        panel2: '#1a1f2e',
        surface: '#202435',
        border: '#252c3d',
        ink: '#e8ecf4',
        muted: '#8892a4',
        faint: '#4e5669',
        ok: '#46c08d',
        osblue: '#6ea8fe',
        'sev-critical': '#ff4d6a',
        'sev-high': '#ff9f45',
        'sev-medium': '#ffd34e',
        'sev-low': '#4cc5ff',
        'sev-info': '#6b7280',
      },
      fontFamily: {
        sans: ['Poppins', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'SF Mono', 'Consolas', 'monospace'],
      },
      backgroundImage: {
        'mirai-gradient': 'linear-gradient(135deg, #93286E, #EB315F)',
      },
      boxShadow: {
        panel: '0 18px 50px rgba(0, 0, 0, 0.24)',
      },
    },
  },
  plugins: [],
} satisfies Config

