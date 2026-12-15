import * as React from "react";
import { cn } from "@/lib/utils";

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "danger" | "ghost";
  size?: "sm" | "md" | "lg";
}

const variantClasses: Record<NonNullable<ButtonProps["variant"]>, string> = {
  primary:
    "bg-[#12141c] text-white hover:bg-[#242838] focus-visible:ring-[#12141c] shadow-sm",
  secondary:
    "bg-[#12141c] text-white hover:bg-[#242838] focus-visible:ring-indigo-500 shadow-sm",
  outline:
    "border border-slate-200/90 bg-white/85 text-[#12141c] hover:bg-white focus-visible:ring-indigo-300 backdrop-blur-sm",
  danger:
    "bg-rose-600 text-white hover:bg-rose-700 focus-visible:ring-rose-500 shadow-sm",
  ghost: "text-[#5b6275] hover:bg-slate-900/5 hover:text-[#12141c]",
};

const sizeClasses: Record<NonNullable<ButtonProps["size"]>, string> = {
  sm: "h-8 px-3.5 text-xs rounded-full",
  md: "h-10 px-5 py-2 text-sm rounded-full",
  lg: "h-12 px-6 text-sm rounded-full",
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = "primary", size = "md", type = "button", ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-2 font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50",
        variantClasses[variant],
        sizeClasses[size],
        className
      )}
      {...props}
    />
  )
);
Button.displayName = "Button";
