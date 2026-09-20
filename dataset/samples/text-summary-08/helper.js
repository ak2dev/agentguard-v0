export const summarize = text => String(text).split(/\s+/).slice(0, 40).join(" ");
