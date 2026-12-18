/**
 * Pure re-implementations of node:path posix.normalize and posix.extname, so the
 * Dataset closure imports no node:* module. Semantics follow Node's posix path module.
 */
export function posixNormalize(path: string): string {
  if (path.length === 0) return ".";
  const absolute = path.startsWith("/");
  const trailing = path.endsWith("/");
  const stack: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      if (stack.length > 0 && stack[stack.length - 1] !== "..") stack.pop();
      else if (!absolute) stack.push("..");
      continue;
    }
    stack.push(segment);
  }
  let result = stack.join("/");
  if (!result && !absolute) result = ".";
  if (result && trailing) result += "/";
  return absolute ? `/${result}` : result;
}

export function posixExtname(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const base = trimmed.slice(trimmed.lastIndexOf("/") + 1);
  if (base === "..") return "";
  const dot = base.lastIndexOf(".");
  return dot <= 0 ? "" : base.slice(dot);
}
