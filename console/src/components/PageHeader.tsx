import { ReactNode } from "react";

export default function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header style={{ marginBottom: "1rem" }}>
      <h1 style={{ marginBottom: "0.35rem" }}>{title}</h1>
      {children}
    </header>
  );
}