#!/usr/bin/env node
import readline from "node:readline";
import { handleJsonRpcRequest } from "../src/index.mjs";

const MAX_LINE_BYTES = 1_048_576;
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame exceeds 1 MiB limit" } }) + "\n");
    return;
  }
  const t = line.trim();
  if (!t) return;
  try {
    const req = JSON.parse(t);
    const resp = handleJsonRpcRequest(req);
    if (resp !== null) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
  }
});
