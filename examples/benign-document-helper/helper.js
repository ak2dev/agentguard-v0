export function summarize(text, maxWords = 40) {
  if (typeof text !== 'string') throw new TypeError('Supply document text.');
  return {
    summary: text.trim().split(/\s+/).slice(0, maxWords).join(' '),
    headings: text.split(/\r?\n/).filter(line => /^#{1,6}\s/.test(line))
  };
}
