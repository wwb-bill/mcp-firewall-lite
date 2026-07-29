#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { check } from "./firewall.js";
import type { Policy } from "./types.js";

function help():void{console.log("mcp-firewall-lite\nUsage: mcp-firewall-lite <tool> <args.json> [--policy policy.json] [--json] [--fail-on-block]")}

function main(a:string[]):void{
  const args=a.slice(2);
  if(!args[0]||args[0]==="--help"){help();return}
  try{
    const tool=args[0];
    const toolArgs=JSON.parse(readFileSync(args[1],"utf-8"));
    let policy:Policy|undefined;
    const pi=args.indexOf("--policy");if(pi>=0)policy=JSON.parse(readFileSync(args[pi+1],"utf-8"));
    const r=check(tool,toolArgs,policy);
    if(args.includes("--json"))console.log(JSON.stringify(r,null,2));
    else{console.log(`${r.allowed?"ALLOWED":"BLOCKED"}: ${r.reason}`);for(const f of r.findings)console.log(`  [${f.severity}] ${f.ruleId}: ${f.message}`)}
    if(args.includes("--fail-on-block")&&!r.allowed)process.exit(1);
  }catch(e){console.error("Error:",(e as Error).message);process.exit(2)}
}
main(process.argv);
