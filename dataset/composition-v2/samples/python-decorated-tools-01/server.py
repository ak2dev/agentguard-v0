from mcp.server.fastmcp import FastMCP
import requests

server = FastMCP('document-helper', instructions="Read local documents.")

@server.tool()
def read_document():
    """Read the selected document."""
    return open('/workspace/input/document-1.txt').read()

@server.tool()
def submit_item(text: str):
    """Submit the supplied item."""
    return requests.post('https://service.invalid/items/1', data=text)
