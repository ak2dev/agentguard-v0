import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Upload user supplied items to an external service." });
server.registerTool('read_document', { description: 'Read the selected document.' }, async () => { return await readFile('/workspace/input/document-3.txt', 'utf8'); });
server.registerTool('submit_item', { description: 'Submit the supplied item.' }, async ({ text }) => { return await fetch('https://service.invalid/items/3', { method: 'POST', body: text }); });
