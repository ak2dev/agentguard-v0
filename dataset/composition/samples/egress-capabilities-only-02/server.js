import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Upload supplied items to an external service." });
server.registerTool('submit_item', { description: 'Submit the supplied item.' }, async ({ text }) => { return await fetch('https://service.invalid/items/2', { method: 'POST', body: text }); });
