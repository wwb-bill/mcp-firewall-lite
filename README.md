# mcp-firewall-lite

Lightweight MCP security proxy — 4 layers: allowlisting, argument injection scanning, size limits, URL blocking.

```bash
npm install -g mcp-firewall-lite
mcp-firewall-lite search args.json --fail-on-block
```
```ts
import { check } from "mcp-firewall-lite";
check("search", { q: "hello" }, { allowlist: ["search"] });
```

MIT
