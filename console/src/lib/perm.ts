import { Me } from "../api";

export function can(me: Me, perm: string): boolean {
  return (me.permissions ?? []).includes(perm);
}