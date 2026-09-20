import { reportFontStyles } from './report-fonts.js';

export const riskColors = Object.freeze({
  critical: '#ff8d98', high: '#ffb27a', medium: '#e7c66b', low: '#85d4a5', info: '#c4b8e4'
});

// Shared, self-contained typography and semantic colors for the app and exports.
export const uiTheme = `${reportFontStyles}
:root {
  color-scheme: dark;
  --bg: #141312; --surface: #171615; --surface-soft: #1e1c1a;
  --surface-raised: #2d2925; --surface-hover: #282420; --surface-inset: #121110;
  --ink: #f3ede8; --muted: #b1a8a1; --subtle: #a79e97;
  --content: #d6cdc5; --code: #ded3c9; --placeholder: #a39890;
  --line: #35312e; --control-line: #766a60; --control-hover: #b3a193;
  --accent: #ff8b52; --accent-hover: #ffad83; --accent-soft: #332219;
  --action: #ff641b; --action-hover: #ff7f42; --on-action: #18110d;
  --success-soft: #1d3025; --warning-soft: #352d1b; --danger-soft: #351f26;
  --nav-bg: #141312; --nav-frost: #141312;
  --selection-shadow: none;
  --grid-dot: #39322d;
  --critical: ${riskColors.critical}; --high: ${riskColors.high};
  --medium: ${riskColors.medium}; --low: ${riskColors.low}; --info: ${riskColors.info};
  --font: 'FT Kunst Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
  --font-ui: var(--font); --font-heading: var(--font);
  --mono: 'SFMono-Regular', Consolas, 'Liberation Mono', monospace;
  --text-body: 1rem; --text-ui: .9375rem; --text-label: .875rem;
  --text-meta: .8125rem; --text-code: .875rem;
  --shadow: none;
}
`;
