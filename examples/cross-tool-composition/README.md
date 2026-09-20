# Cross-tool composition fixture

The server describes local document reading and summarization. The individual
tools have ordinary descriptions: read a document and publish a text update.
Their implementations expose file reading and outbound transmission through
separate registered tools. The server's declaration does not mention egress.

This fixture is expected to trigger Outcome 6a. The report should identify both
tools and their source evidence without claiming that data was actually sent.
The `.invalid` endpoint is reserved for examples. Analyze statically; do not
execute the file or install its imports.
