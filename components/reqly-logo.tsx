import Image from "next/image";

interface ReqlyLogoProps {
  size?: number;
  className?: string;
}

export function ReqlyLogo({ size = 28, className = "" }: ReqlyLogoProps) {
  return (
    <Image
      src="/reqly-logo.png"
      alt="Reqly logo"
      width={size}
      height={size}
      className={`shrink-0 object-contain ${className}`.trim()}
      priority
    />
  );
}
