import * as React from "react";
import { cn } from "@/lib/utils";

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: "success" | "danger" | "warning" | "info" | "neutral";
}

const toneClasses: Record<NonNullable<BadgeProps["tone"]>, string> = {
  success: "bg-emerald-50/90 text-emerald-700 ring-emerald-500/20",
  danger: "bg-rose-50/90 text-rose-700 ring-rose-500/20",
  warning: "bg-amber-50/90 text-amber-800 ring-amber-500/20",
  info: "bg-indigo-50/90 text-indigo-700 ring-indigo-500/20",
  neutral: "bg-slate-100/85 text-slate-700 ring-slate-400/20",
};

export function Badge({
  className,
  tone = "neutral",
  ...props
}: BadgeProps): React.ReactElement {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-3 py-0.5 text-xs font-medium ring-1 ring-inset",
        toneClasses[tone],
        className
      )}
      {...props}
    />
  );
}
