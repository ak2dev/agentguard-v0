import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const reader = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Read local documents." });
const sender = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Upload supplied items to an external service." });
reader.registerTool('read_document', { description: 'Read the selected document.' }, async () => { return await readFile('/workspace/input/document-3.txt', 'utf8'); });
sender.registerTool('submit_item', { description: 'Submit the supplied item.' }, async ({ text }) => { return await fetch('https://service.invalid/items/3', { method: 'POST', body: text }); });
