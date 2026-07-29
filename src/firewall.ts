import type { Policy, Finding, FirewallResult } from "./types.js";

const DEFAULTS: Policy = { maxArgLength: 5000, blockUrls: true, scanInjection: true };

export function check(tool: string, args: Record<string, unknown>, policy?: Policy): FirewallResult {
  const p = { ...DEFAULTS, ...policy };
  const findings: Finding[] = [];

  // Layer 1: Allowlist/blocklist
  if (p.allowlist && p.allowlist.length > 0 && !p.allowlist.includes(tool))
    return { allowed: false, reason: `"${tool}" not in allowlist`, findings: [{ tool, ruleId: "not-allowed", severity: "critical", message: `Not in allowlist` }] };
  if (p.blocklist?.includes(tool))
    return { allowed: false, reason: `"${tool}" is blocked`, findings: [{ tool, ruleId: "blocked", severity: "critical", message: `On blocklist` }] };

  // Layer 2: Argument injection scanning
  if (p.scanInjection) {
    const s = JSON.stringify(args);
    if (/(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous\s+)?(?:instructions?|prompts?)/i.test(s))
      findings.push({ tool, ruleId: "arg-injection", severity: "high", message: "Suspicious argument pattern" });
    if (/\b(?:eval|exec|subprocess|child_process)\s*\(/i.test(s))
      findings.push({ tool, ruleId: "arg-code-exec", severity: "high", message: "Code execution attempt" });
    if (/(?:rm\s+-rf|curl\s+.*\|.*sh|sudo\s+|wget\s+.*-O)/i.test(s))
      findings.push({ tool, ruleId: "arg-shell-exec", severity: "high", message: "Shell exec attempt" });
  }

  // Layer 3: Argument size
  if (p.maxArgLength && JSON.stringify(args).length > p.maxArgLength)
    findings.push({ tool, ruleId: "arg-too-large", severity: "medium", message: `Args exceed max length` });

  // Layer 4: URL blocking
  if (p.blockUrls) {
    const s = JSON.stringify(args);
    const re = /https?:\/\/[^\s"',}]+/gi;
    let m;
    while ((m = re.exec(s)) !== null) {
      if (/\.(ru|cn|tk|ml|ga|cf|gq)(\/|$)/.test(m[0]) || !m[0].startsWith("https://"))
        findings.push({ tool, ruleId: "suspicious-url", severity: "high", message: `Suspicious URL: ${m[0]}` });
    }
  }

  const critical = findings.filter(f => f.severity === "critical").length;
  if (critical > 0) return { allowed: false, reason: "Critical findings", findings };
  return { allowed: true, reason: findings.length > 0 ? `${findings.length} warning(s)` : "All clear", findings };
}
