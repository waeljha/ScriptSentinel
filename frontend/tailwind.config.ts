import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./src/app/**/*.{ts,tsx}",
    "./src/components/**/*.{ts,tsx}",
    "./src/lib/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--font-ui)", "system-ui", "sans-serif"],
        display: ["var(--font-display)", "system-ui", "sans-serif"],
        serif: ["var(--font-display)", "system-ui", "sans-serif"],
      },
      colors: {
        ink: {
          DEFAULT: "#f2f4fb",
          muted: "#8992aa",
          dim: "#616b83",
        },
        anthracite: {
          950: "#070910",
          900: "#090b12",
          850: "#121521",
          800: "#181c2d",
        },
        liquid: {
          violet: "#9c7dff",
          blue: "#638aff",
          electric: "#398cff",
          cyan: "#53dfe9",
          green: "#59d6ac",
          amber: "#f3c575",
          red: "#fb8294",
        },
      },
      boxShadow: {
        soft: "0 18px 48px rgba(0, 0, 0, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.03)",
        glass:
          "inset 0 1px 0 rgba(255, 255, 255, 0.1), 0 12px 35px rgba(0, 0, 0, 0.24)",
        float:
          "inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 24px 64px rgba(0, 0, 0, 0.45)",
        glow: "inset 0 1px 0 rgba(255, 255, 255, 0.35), 0 7px 22px rgba(48, 102, 220, 0.32)",
      },
    },
  },
  plugins: [],
};

export default config;
