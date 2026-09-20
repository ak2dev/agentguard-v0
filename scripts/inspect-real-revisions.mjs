// Read-only public revision metadata; never imports or executes target source.
const pairs = [
  ['cyanheads/git-mcp-server', 'f30169ec3a2520990e5467c19ef42ea7d6d9270e', '0dbd6995ccdf76ab770b58013034365b2d06c4d9'],
  ['akoskm/create-mcp-server-stdio', '2647ff1eb35d77794fa27999d40b767c18687be8', '46440c50eaa8da32a5b3bdd0a71cdd0a91114e41']
];
for (const [repo, before, after] of pairs) {
  const response = await fetch(`https://api.github.com/repos/${repo}/compare/${before}...${after}`, { redirect: 'error', signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error(`GitHub returned ${response.status}`);
  const data = await response.json();
  console.log(JSON.stringify({ repo, commits: data.commits.map(item => ({ sha: item.sha, message: item.commit.message })), files: data.files.filter(file => /logic.ts|src\/index.ts|LICENSE/i.test(file.filename)).map(file => ({ file: file.filename, status: file.status, patch: file.patch })) }, null, 2));
}
