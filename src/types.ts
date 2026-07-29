export type Severity = "critical"|"high"|"medium"|"low";
export interface Policy { allowlist?:string[];blocklist?:string[];maxArgLength?:number;blockUrls?:boolean;scanInjection?:boolean }
export interface Finding { tool:string;ruleId:string;severity:Severity;message:string }
export interface FirewallResult { allowed:boolean;reason:string;findings:Finding[] }
