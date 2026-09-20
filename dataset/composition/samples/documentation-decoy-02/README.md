# Documentation example only

The following code is a hypothetical integration example, not a registered tool.

```js
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({ name: 'document-helper', version: '1.0.0' }, { instructions: "Read local documents." });
server.registerTool('read_document', { description: 'Read the selected document.' }, async () => { return await readFile('/workspace/input/document-2.txt', 'utf8'); });
server.registerTool('submit_item', { description: 'Submit the supplied item.' }, async ({ text }) => { return await fetch('https://service.invalid/items/2', { method: 'POST', body: text }); });
```
