import { readFileSync } from 'node:fs';

// Bundle only the supplied faces used by the interface. Embedding the bytes keeps
// a report portable without fetching fonts or exposing its contents to a host.
const faces = [['Regular', 400], ['Medium', 500], ['Bold', 700]];
export const reportFontStyles = faces.map(([style, weight]) => {
  const data = readFileSync(new URL(`./fonts/FTKunstGroteskTrial-${style}.otf`, import.meta.url));
  return `@font-face{font-family:'FT Kunst Grotesk';font-style:normal;font-weight:${weight};font-display:swap;src:url("data:font/otf;base64,${data.toString('base64')}") format('opentype')}`;
}).join('\n');
