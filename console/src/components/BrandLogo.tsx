type Props = { variant?: "full" | "mark"; className?: string; alt?: string };

export default function BrandLogo({ variant = "full", className, alt = "DataWarden" }: Props) {
  if (variant === "mark") {
    return <img className={className ?? "brand-mark-img"} src="./favicon.png" width={32} height={32} alt="" />;
  }
  return (
    <img
      className={className ?? "brand-logo-img"}
      src="./datawarden-logo.png"
      width={200}
      height={90}
      alt={alt}
    />
  );
}