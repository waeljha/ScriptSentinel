import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/app/**/*.{ts,tsx}",
    "./src/components/**/*.{ts,tsx}",
    "./src/lib/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--font-sans)", "system-ui", "sans-serif"],
        serif: ["var(--font-serif)", "Georgia", "serif"],
      },
      colors: {
        ink: {
          DEFAULT: "#12141c",
          muted: "#5b6275",
        },
        skywash: {
          50: "#f7f8ff",
          100: "#eef1ff",
          200: "#d8e0ff",
          300: "#b5c5ff",
          400: "#8da7ff",
        },
      },
      boxShadow: {
        soft: "0 20px 50px -20px rgba(99, 118, 210, 0.16)",
        glass: "0 8px 32px -8px rgba(42, 56, 128, 0.12)",
        float: "0 24px 64px -16px rgba(56, 74, 158, 0.20)",
      },
    },
  },
  plugins: [],
};

export default config;
