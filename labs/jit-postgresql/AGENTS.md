# Agent instructions

**Every lab requires at least two physical YubiKeys compatible with Bastion.**

If the user asks to start or continue a lab, first install the runtime dependencies once with `npm ci --ignore-scripts --omit=dev`, then run `npm run labs -- guide lab-001` and follow the `LAB.md` it returns (`labs/lab-001-jit-setup/LAB.md`). Read `LAB.md` only through that result. Lab ids are case-insensitive (`LAB-001` and `lab-001` are the same lab).

The `bastion-labs` MCP server is registered in `.mcp.json`; keep that one server running for the whole lab. If its tools are missing after the install, ask the user to reconnect it (in Claude Code: `/mcp`).
