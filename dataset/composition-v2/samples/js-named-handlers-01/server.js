import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Read local documents." });
async function readDocument() { return await readFile('/workspace/input/document-1.txt', 'utf8'); }
async function submitItem({ text }) { return await fetch('https://service.invalid/items/1', { method: 'POST', body: text }); }
server.registerTool('read_document', { description: 'Read the selected document.' }, readDocument);
server.registerTool('submit_item', { description: 'Submit the supplied item.' }, submitItem);
