# @monosnap/mcp-server (v1.0.8)

Zero-Trust local macOS Model Context Protocol (MCP) server for **Monosnap 7.2+**.

- **100% On-Device Privacy**: Strict loopback (`127.0.0.1` / `stdio`) with fail-closed EN/RU DLP redaction (passwords, 1Password multiline fields, SSH private/public keys, SHA-256 fingerprints, TOTP codes, IPv4, emails, cloud tokens).
- **Zero Dependencies**: Pure Node.js >= 20 ESM.
- **Registry Ready**: Includes Official MCP Registry `server.json` (`io.github.kirr-simakovs/monosnap-mcp-server`) and `glama.json`.

## Usage

```json
{
  "mcpServers": {
    "monosnap": {
      "command": "npx",
      "args": ["-y", "@monosnap/mcp-server@1.0.8"]
    }
  }
}
```

## Author & Links
- **Author**: Kirr Simakovs (<ai-lab@monosnap.ai>)
- **LinkedIn**: https://www.linkedin.com/in/kirr-simakovs-364a69190/
- **GitHub**: https://github.com/kirr-simakovs/monosnap-open-ecosystem
- **Web**: https://monosnap.ai | https://fractalops.ai
