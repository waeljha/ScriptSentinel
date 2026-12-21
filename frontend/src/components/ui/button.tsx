import * as React from "react";
import { cn } from "@/lib/utils";

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "danger" | "ghost";
  size?: "sm" | "md" | "lg";
}

const variantClasses: Record<NonNullable<ButtonProps["variant"]>, string> = {
  primary: "ss-glass ss-btn-primary text-[#052015] font-bold",
  secondary:
    "ss-glass text-[#eef5f1] hover:text-white",
  outline:
    "border border-[#bde2d8]/16 bg-white/[0.025] text-[#c2d0c9] hover:border-[#bde2d8]/30 hover:bg-white/[0.06] hover:text-[#eef5f1] backdrop-blur-md",
  danger:
    "border border-[#fb8294]/35 bg-[#c2405c]/25 text-[#ffd5dc] hover:bg-[#c2405c]/40",
  ghost: "text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]",
};

const sizeClasses: Record<NonNullable<ButtonProps["size"]>, string> = {
  sm: "h-8 px-3 text-xs rounded-[11px]",
  md: "h-10 px-4 text-xs rounded-[13px]",
  lg: "h-11 px-5 text-xs rounded-[13px]",
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant = "primary",
      size = "md",
      type = "button",
      ...props
    },
    ref
  ) => (
    <button
      ref={ref}
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-2 font-semibold transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#53dfe9]/50 disabled:pointer-events-none disabled:opacity-55",
        variantClasses[variant],
        sizeClasses[size],
        className
      )}
      {...props}
    />
  )
);
Button.displayName = "Button";
