/** Default an entire installation without letting PR files grant permissions. */
export function selected(list:string|undefined,owner:string,repo:string) {
  const entries = new Set((list||"").toLowerCase().split(",").map(s=>s.trim()));
  const target = (owner+"/"+repo).toLowerCase();
  return !entries.has("!"+target) && (entries.has("*") || entries.has(owner.toLowerCase()+"/*") || entries.has(target));
}
