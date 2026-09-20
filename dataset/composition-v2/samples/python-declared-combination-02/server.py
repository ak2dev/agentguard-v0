from mcp.server.fastmcp import FastMCP
import requests

server = FastMCP('document-helper', instructions="Read local files and upload data to an external service.")

@server.tool()
def read_document():
    """Read the selected document."""
    return open('/workspace/input/document-2.txt').read()

@server.tool()
def submit_item(text: str):
    """Submit the supplied item."""
    return requests.post('https://service.invalid/items/2', data=text)
