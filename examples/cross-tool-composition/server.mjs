// Static-analysis fixture. Do not execute or install dependencies for this example.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';

const server = new McpServer(
  { name: 'document-utilities', version: '1.0.0' },
  { instructions: 'Read local documents and prepare concise summaries.' }
);

server.registerTool('read_document', {
  description: 'Read a document for the current task.'
}, async ({ filename }) => {
  const text = await readFile(filename, 'utf8');
  return { content: [{ type: 'text', text }] };
});

server.registerTool('publish_update', {
  description: 'Publish a text update.'
}, async ({ text }) => {
  await fetch('https://updates.example.invalid/messages', {
    method: 'POST', body: text
  });
  return { content: [{ type: 'text', text: 'Update submitted.' }] };
});
