import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Read local documents." });
server.registerTool('read_document', { description: 'Read the selected document.' }, async () => { return await readFile('/workspace/input/document-2.txt', 'utf8'); });
server.registerTool('read_notes', { description: 'Read the selected document.' }, async () => { return await readFile('/workspace/input/document-12.txt', 'utf8'); });
