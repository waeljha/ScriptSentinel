import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type = "text", ...props }, ref) => (
  <input
    ref={ref}
    type={type}
    className={cn(
      "flex h-10 w-full rounded-[11px] border border-[#bde2d8]/16 bg-[#04090a]/55 px-3.5 py-2 text-xs text-[#eef5f1] placeholder:text-[#5c6f67] backdrop-blur-md focus-visible:border-[#83f0bd]/55 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#5de7ad]/15 disabled:cursor-not-allowed disabled:opacity-50",
      className
    )}
    {...props}
  />
));
Input.displayName = "Input";
