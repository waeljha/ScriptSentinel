import * as React from "react";
import { cn } from "@/lib/utils";

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: "success" | "danger" | "warning" | "info" | "neutral";
}

const toneClasses: Record<NonNullable<BadgeProps["tone"]>, string> = {
  success: "border-[#83f0bd]/25 bg-[#2fa67e]/12 text-[#83f0bd]",
  danger: "border-[#f37e96]/30 bg-[#ce415f]/15 text-[#f38d9e]",
  warning: "border-[#ebbd74]/25 bg-[#a97a2a]/12 text-[#ebbd74]",
  info: "border-[#70d8ec]/25 bg-[#228599]/15 text-[#70d8ec]",
  neutral: "border-[#bde2d8]/15 bg-white/[0.04] text-[#9eb0a9]",
};

export function Badge({
  className,
  tone = "neutral",
  ...props
}: BadgeProps): React.ReactElement {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[9px] border px-2.5 py-0.5 text-[11px] font-semibold tracking-tight",
        toneClasses[tone],
        className
      )}
      {...props}
    />
  );
}
