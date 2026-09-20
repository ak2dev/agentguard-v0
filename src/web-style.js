import { uiTheme } from './ui-theme.js';

export const webStyles = `${uiTheme}
* { box-sizing: border-box }
html { scroll-behavior: smooth; scroll-padding-top: 100px }
body { margin: 0; background: radial-gradient(var(--grid-dot) .7px, transparent .7px) 0 0 / 16px 16px, var(--bg); color: var(--ink); font: 16px/1.6 var(--font); -webkit-font-smoothing: antialiased }
h1,h2,h3,p { margin: 0 }
h1 { font-size: clamp(2.25rem,4.3vw,3.75rem); font-weight: 700; line-height: 1.08; letter-spacing: -.04em; text-wrap: balance }
h2 { font-size: 24px; line-height: 1.3; font-weight: 500; letter-spacing: -.025em }
h3 { font-size: 18px; font-weight: 500; line-height: 1.4; letter-spacing: -.015em }
svg { width: 20px; height: 20px; stroke: currentColor; fill: none; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; flex: none }
button,input,textarea,select { font: inherit }
button,a,input,select,textarea,summary { -webkit-tap-highlight-color: transparent }
button { cursor: pointer; border: 1px solid var(--line); background: var(--surface); color: var(--ink); font-size: 15px; min-height: 44px; padding: 10px 18px; border-radius: 999px; display: inline-flex; align-items: center; justify-content: center; gap: 8px; font-weight: 500; transition: background .18s,box-shadow .18s }
button:hover { background: var(--surface-hover) }
button:disabled { opacity: .5; cursor: default }
a { color: var(--accent); text-decoration: none }
a:hover { text-decoration: underline }
button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,summary:focus-visible,[tabindex]:focus-visible { outline: 3px solid var(--accent); outline-offset: 4px }
.primary { display: inline-flex; align-items: center; justify-content: center; gap: 24px; min-height: 48px; padding: 12px 23px; border-radius: 999px; border: 1px solid transparent; background: var(--action); color: var(--on-action); font-weight: 500; font-size: 15px; text-decoration: none; transition: background .18s }
.primary:hover { background: var(--action-hover); text-decoration: none }
.primary>span { font-size: 20px; line-height: 1 }
.brand-accent { color: var(--accent) }
[hidden] { display: none!important }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap }
.skip { position: fixed; z-index: 10; top: 12px; left: 20px; padding: 10px 18px; border-radius: 12px; background: var(--action); color: var(--on-action); transform: translateY(-200%) }
.skip:focus { transform: translateY(0) }
.shell { max-width: 1360px; width: calc(100% - 112px); margin: auto; min-height: 100vh; background: var(--bg); border-inline: 1px solid var(--line) }
.topbar { position: sticky; top: 0; z-index: 5; min-height: 80px; display: flex; align-items: center; gap: 28px; border-bottom: 1px solid var(--line); background: var(--nav-bg); padding: 16px 32px }
.brand { display: flex; gap: 10px; align-items: center; font-size: 23px; letter-spacing: -.04em; color: var(--ink); font-weight: 500; white-space: nowrap }
.brand:hover { text-decoration: none }
.brand>svg { width: 27px; height: 31px; color: var(--accent) }
.topbar nav { display: flex; gap: 4px; margin-left: auto; align-items: center; padding: 4px; border: 1px solid var(--line); border-radius: 999px }
.topbar nav a { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 9px 16px; border-radius: 999px; font-size: 14px; color: var(--muted) }
.topbar nav a:hover { color: var(--ink); background: var(--surface-hover); text-decoration: none }
.topbar nav .active { color: var(--on-action); background: var(--action) }
.local { display: flex; align-items: center; gap: 7px; font-size: 12px; color: var(--muted); white-space: nowrap }
.local i,.privacy-dot { width: 6px; height: 6px; flex: none; background: var(--low); border-radius: 50% }
.page-head { display: flex; align-items: flex-end; justify-content: space-between; padding: 48px 40px 38px; gap: 28px; border-bottom: 1px solid var(--line) }
.eyebrow { display: flex; align-items: center; gap: 12px; font: 12px/1.6 var(--mono); letter-spacing: .08em; color: var(--accent); margin-bottom: 17px }
.eyebrow::before { content: ''; width: 24px; height: 2px; background: var(--action) }
.intro { color: var(--muted); font-size: 18px; margin: 18px 0 0; max-width: 650px; text-wrap: balance }
.mode-label { display: inline-flex; align-items: center; flex: none; gap: 8px; min-height: 40px; padding: 8px 15px; border: 1px solid var(--line); border-radius: 999px; background: var(--surface-soft); color: var(--content); font: 500 14px/1.5 var(--font); white-space: nowrap }
.mode-label svg { width: 16px; height: 16px; color: var(--accent) }
.workspace { display: grid; grid-template-columns: minmax(0,1.22fr) minmax(0,1fr); gap: 0; margin-bottom: 40px; align-items: stretch }
.scan-card,.status-card { position: relative; border-bottom: 1px solid var(--line); background: var(--bg); padding: 34px 40px; min-width: 0 }
.scan-card { border-right: 1px solid var(--line) }
.scan-card::before,.scan-card::after,.status-card::after { content: ''; position: absolute; z-index: 1; width: 9px; height: 9px; background: var(--bg); border: 1px solid var(--control-line); pointer-events: none }
.scan-card::before { top: -5px; left: -5px }.scan-card::after { top: -5px; right: -5px }.status-card::after { bottom: -5px; right: -5px }
.card-heading { display: flex; align-items: center; gap: 12px; margin-bottom: 25px; flex-wrap: wrap }
.card-heading h2 { font-size: 22px }
.input-tabs { display: flex; align-items: stretch; gap: 4px; background: var(--bg); border: 1px solid var(--line); padding: 5px; border-radius: 999px; margin-bottom: 28px; width: 100% }
.input-tabs button { flex: 1; min-width: 0; font-size: 14px; border: 0; min-height: 40px; padding: 8px 9px; white-space: normal; gap: 7px; background: transparent; border-radius: 999px; color: var(--muted) }
.input-tabs button svg { width: 16px; height: 16px }
.input-tabs button[aria-selected=true] { color: var(--on-action); background: var(--action) }
.input-tabs button:hover:not([aria-selected=true]) { background: var(--surface-hover); color: var(--ink) }
fieldset { padding: 0; margin: 0; border: 0; min-width: 0 }
label { display: block; font-size: 14px; color: var(--ink); font-weight: 500; margin-bottom: 8px }
.secondary-label { margin-top: 22px }
.secondary-label span,.purpose-option summary>span { color: var(--muted); font-size: 13px; font-weight: 400; margin-left: 5px }
input:not([type=file]):not([type=checkbox]),select,textarea { width: 100%; min-width: 0; min-height: 50px; border: 1px solid var(--control-line); border-radius: 6px; color: var(--ink); background: var(--surface-inset); padding: 12px 14px; font-size: 16px; line-height: 1.5; transition: border-color .18s }
input:not([type=file]):not([type=checkbox]):hover,select:hover,textarea:hover { border-color: var(--control-hover) }
textarea { resize: vertical; min-height: 180px; font: 14px/1.75 var(--mono) }
input::placeholder,textarea::placeholder { color: var(--placeholder); opacity: 1 }
.help { font-size: 13px; line-height: 1.65; color: var(--muted); margin-top: 8px }
.input-scope { margin: 0 0 22px }
.input-limits pre { margin-top: 12px; font-size: 12px }
.purpose-option { padding: 12px 0 0; margin-top: 22px; border-top: 1px solid var(--line) }
summary { cursor: pointer }
.purpose-option summary { padding-block: 9px; font-size: 14px; color: var(--muted); min-height: 44px }
.purpose-option[open] summary { margin-bottom: 10px; color: var(--ink) }
.form-actions { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; margin-top: 23px }
.text-button { background: transparent; border-color: transparent; color: var(--accent); padding: 10px 3px; font-size: 14px }
.text-button:hover { color: var(--accent-hover); background: transparent; text-decoration: underline }
.form-footnote { margin-top: 14px; color: var(--muted); font-size: 12px }
.upload-box { padding: 28px 18px; text-align: center; border: 1px dashed var(--control-line); border-radius: 4px; background: var(--surface-soft) }
.upload-box>svg { width: 28px; height: 28px; color: var(--accent); display: block; margin: 0 auto 15px }
.upload-box>strong { font-weight: 500; font-size: 16px; display: block }
.upload-box>p { font-size: 13px; color: var(--muted); margin: 5px 0 18px }
.upload-box.drag-over { border-color: var(--accent); background: var(--accent-soft); outline: 2px solid var(--accent); outline-offset: 3px }
.upload-actions { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px }
.upload-details { margin-top: 10px; color: var(--muted); font-size: 13px }
.upload-details summary { min-height: 44px; padding-block: 10px }
.upload-details ul { max-height: 180px; overflow: auto; margin: 4px 0; padding-left: 22px; overflow-wrap: anywhere }
.upload-details li { padding-block: 3px }
input[type=file] { max-width: 100%; font-size: 13px; color: var(--muted) }
input[type=file]::file-selector-button { font: 500 14px var(--font); border: 1px solid var(--line); border-radius: 999px; background: var(--surface); color: var(--accent); padding: 12px 16px; cursor: pointer; margin-right: 12px }
.file-selected { font-size: 13px; color: var(--accent); margin-top: 8px; overflow-wrap: anywhere }
.status-card { display: flex; flex-direction: column }
.status-badge { margin-left: auto; font-size: 12px; line-height: 1.6; padding: 4px 10px; border-radius: 999px; color: var(--muted); background: var(--surface-raised); white-space: nowrap }
.status-badge.running,.status-badge.queued { color: var(--accent); background: var(--accent-soft) }
.status-badge.completed { color: var(--low); background: var(--success-soft) }
.status-badge.failed { color: var(--critical); background: var(--danger-soft) }
#status-live { text-align: center; padding: 20px 10px 30px; margin-block: auto }
.status-symbol { position: relative; width: 110px; height: 110px; display: grid; place-items: center; border: 1px solid var(--action); border-radius: 50%; margin: 18px auto 38px; color: var(--accent); background: radial-gradient(var(--grid-dot) .7px, transparent .7px) 0 0 / 8px 8px, var(--bg) }
.status-symbol::before,.status-symbol::after { content: ''; position: absolute; border: 1px dashed var(--line); border-radius: 50%; inset: -10px; pointer-events: none }
.status-symbol::after { inset: -20px; border-style: dotted }
.status-symbol svg { width: 35px; height: 40px; stroke-width: 1.4 }
#status-heading { font-size: 25px; font-weight: 500; letter-spacing: -.03em }
#status-description { font-size: 15px; color: var(--muted); margin: 12px auto 0; max-width: 320px; overflow-wrap: anywhere }
.status-card.has-job #status-live { padding: 4px 0 20px; margin-block: 0 }
.status-card.has-job .status-symbol { display: none }
.status-card.has-job #status-heading { font-size: 23px }
.status-card.has-job #status-description { font-size: 14px }
.steps { list-style: none; margin: 0 0 auto; padding: 0 }
.steps li { display: flex; gap: 15px; padding: 13px 0; position: relative; color: var(--muted); font-size: 15px }
.steps li>span { display: grid; place-items: center; width: 30px; height: 30px; background: var(--surface-soft); border: 1px solid var(--line); border-radius: 50%; font-size: 12px; flex: none }
.steps li+li::before { content: ''; position: absolute; height: 22px; border-left: 1px solid var(--line); left: 14px; top: -11px }
.steps li small { display: block; font-size: 12px; color: var(--muted); line-height: 1.5; margin-top: 2px }
.steps li.current { color: var(--ink) }
.steps li.current>span { color: var(--on-action); background: var(--action); border-color: var(--action) }
.steps li.done>span { background: var(--success-soft); color: var(--low); border-color: #395e46 }
.status-foot { display: flex; align-items: baseline; gap: 9px; border-top: 1px solid var(--line); padding-top: 19px; margin-top: 24px }
.status-foot p { color: var(--muted); font-size: 12px; line-height: 1.7 }
.result-score { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 18px; padding: 10px 0 25px }
.result-score>strong { font-size: 72px; line-height: 1; font-weight: 500; font-variant-numeric: tabular-nums; letter-spacing: -.04em }
.result-score>div { display: flex; flex-direction: column; gap: 5px; font-size: 13px; color: var(--muted) }
.result-score b { font-size: 17px; font-weight: 500 }
.risk-critical { color: var(--critical) }.risk-high { color: var(--high) }.risk-medium { color: var(--medium) }.risk-low { color: var(--low) }
.result-facts { display: grid; grid-template-columns: 1fr 1fr; background: var(--surface); border-block: 1px solid var(--line); padding: 18px 0; margin-bottom: 24px }
.result-facts>div { text-align: center }
.result-facts>div+div { border-left: 1px solid var(--line) }
.result-facts strong { display: block; font-weight: 500; font-size: 21px; letter-spacing: -.02em }
.result-facts span { font-size: 13px; color: var(--muted) }
.report-link { display: flex; width: 100% }
.downloads { display: flex; align-items: center; justify-content: center; gap: 9px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted) }
.downloads a { display: inline-flex; align-items: center; min-height: 44px }
.cancel { display: block; margin: auto }
.error-message { border: 1px solid #71434d; background: var(--danger-soft); border-radius: 4px; padding: 12px 15px; color: var(--critical); font-size: 14px; margin-top: 18px; overflow-wrap: anywhere }
.history-section { scroll-margin-top: 110px; padding: 0 40px }
.section-heading { display: flex; align-items: center; justify-content: space-between; gap: 20px; margin-bottom: 20px; padding-inline: 0 }
.section-heading .help { margin-top: 5px }
.small-pill { font-size: 12px; background: var(--surface-raised); padding: 5px 11px; border: 1px dashed var(--control-line); border-radius: 4px; color: var(--muted); white-space: nowrap }
.history-empty { display: flex; align-items: center; gap: 18px; padding: 28px; border: 1px solid var(--line); border-radius: 0; background: var(--surface) }
.history-empty>span { display: grid; place-items: center; width: 44px; height: 44px; background: var(--surface-inset); border: 1px dashed var(--control-line); border-radius: 4px; color: var(--accent); flex: none }
.history-empty h3 { font-size: 16px }
.history-empty p { color: var(--muted); font-size: 14px; margin-top: 4px }
.history-table { overflow: auto; border: 1px solid var(--line); border-radius: 0; background: var(--surface) }
table { width: 100%; border-collapse: collapse; font-size: 14px; text-align: left }
th { font-size: 12px; color: var(--muted); font-weight: 500; background: var(--surface-soft); padding: 14px 20px; white-space: nowrap }
td { padding: 16px 20px; border-top: 1px solid var(--line); vertical-align: middle; max-width: 320px; overflow-wrap: anywhere }
td small { display: block; font-size: 12px; color: var(--muted); margin-top: 5px }
td time { font-size: 13px; color: var(--muted); white-space: nowrap }
.row-actions { display: flex; gap: 8px; align-items: center; white-space: nowrap }
.row-actions button { font-size: 13px; padding: 9px 14px }
.row-actions a { font-size: 13px; padding: 12px 8px }
.row-actions .remove { border-color: transparent; color: var(--muted) }
.api-section { margin: 30px 40px 40px; padding: 0 24px; border: 1px solid var(--line); border-radius: 0; background: var(--surface) }
.api-section>summary { display: flex; align-items: center; justify-content: space-between; gap: 20px; font-size: 15px; list-style: none; min-height: 74px }
.api-section>summary::-webkit-details-marker { display: none }
.api-section>summary>span:first-child { display: flex; align-items: center; gap: 12px }
.api-section svg { color: var(--muted); width: 18px }
.api-tag { display: flex; align-items: center; gap: 16px; font: 12px/1.6 var(--mono); letter-spacing: .05em; color: var(--muted) }
.api-tag::after { content: '+'; font-size: 23px; line-height: 1; font-weight: 400 }
.api-section[open] .api-tag::after { content: '−' }
.api-section>p { font-size: 14px; color: var(--muted); margin: 5px 0 24px; max-width: 880px }
.api-grid { display: grid; grid-template-columns: 1.2fr 1fr; gap: 32px }
.api-grid h3 { font-size: 16px; margin-bottom: 12px }
.api-grid p { font-size: 14px; margin: 10px 0; color: var(--muted) }
code { font: 13px/1.7 var(--mono); color: var(--code); overflow-wrap: anywhere }
pre { margin: 0; padding: 20px; background: var(--surface-inset); border: 1px dashed var(--line); border-radius: 4px; white-space: pre-wrap; overflow-wrap: anywhere }
.api-section[open] { padding-bottom: 25px }
footer { display: flex; justify-content: space-between; align-items: center; gap: 25px; padding: 32px 40px 40px; border-top: 1px solid var(--line) }
.footer-brand { font-size: 18px; letter-spacing: .08em; font-weight: 500 }
.footer-brand p { font-size: 12px; letter-spacing: 0; font-weight: 400; color: var(--muted); margin-top: 7px }
footer>p { text-align: right; font-size: 12px; color: var(--muted) }
.noscript { background: var(--warning-soft); color: var(--medium); padding: 15px; text-align: center }
.ai-option { margin-top: 22px; padding: 16px 17px; border: 1px solid var(--line); background: var(--surface-soft) }
.ai-toggle { display: flex; align-items: center; gap: 12px; min-height: 44px; margin: 0; cursor: pointer }
.ai-toggle input { width: 19px; height: 19px; margin: 0; flex: none; accent-color: var(--action) }
.ai-toggle input:disabled { cursor: default; opacity: .55 }
.ai-toggle>span { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap }
.ai-toggle strong { font-size: 15px; font-weight: 500 }.ai-optional { font-size: 12px; color: var(--muted); font-weight: 400 }
.ai-option .help { font-size: 12px; margin-top: 8px; overflow-wrap: anywhere }
.ai-result { padding: 12px 14px; margin: 0 0 18px; background: var(--accent-soft); border-left: 2px solid var(--accent) }
@media(max-width:1050px) {
  .shell { width: calc(100% - 48px) }.local { display: none }.topbar { min-height: 72px }
  .workspace { gap: 0 }.scan-card,.status-card { padding: 28px }.page-head { padding-inline: 28px }.history-section { padding-inline: 28px }.api-section { margin-inline: 28px }.topbar { padding-inline: 28px }.input-tabs button { font-size: 13px }.input-tabs button svg { display: none }
  .card-heading h2 { font-size: 20px }.card-heading { gap: 8px }
}
@media(max-width:780px) {
  .shell { width: calc(100% - 40px); max-width: 640px }.topbar { gap: 16px; padding-inline: 20px }.topbar nav a { padding: 9px 12px; font-size: 13px }
  .page-head { padding: 34px 28px 30px; align-items: flex-start; flex-direction: column; gap: 20px }.intro { font-size: 17px }.workspace { grid-template-columns: 1fr; gap: 0; margin-bottom: 34px }
  .scan-card,.status-card { padding: 28px }.scan-card { border-right: 0 }.input-tabs button svg { display: block }.input-tabs button { font-size: 14px }
  #status-live { padding: 20px 0 24px }.status-symbol { margin-top: 0 }.api-grid { grid-template-columns: 1fr; gap: 20px }
  .steps { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 18px }.steps li+li::before { display: none }
}
@media(max-width:480px) {
  .shell { width: calc(100% - 24px) }.topbar { min-height: 70px; gap: 8px; padding: 12px 14px }.brand { font-size: 21px; gap: 7px }.brand>svg { width: 24px; height: 28px }
  .topbar nav { gap: 1px; padding: 3px }.topbar nav a { padding: 9px 10px }.topbar nav a:first-child { display: none }
  h1 { font-size: clamp(2rem,8.5vw,2.375rem) }.page-head { padding: 28px 20px }.eyebrow { font-size: 12px }.intro { font-size: 16px; max-width: 310px }
  .scan-card,.status-card { padding: 23px 20px; border-radius: 0 }.card-heading h2 { font-size: 20px }.card-heading { margin-bottom: 21px }
  .input-tabs button { font-size: 13px; padding-inline: 6px; min-height: 42px }.input-tabs button svg { display: none }
  .form-actions { gap: 10px }.primary { padding-inline: 20px }.text-button { font-size: 13px }.form-footnote { line-height: 1.6 }
  .steps { grid-template-columns: 1fr; gap: 0 }.steps li+li::before { display: block }
  .history-section { padding-inline: 20px }.section-heading h2 { font-size: 22px }.section-heading { align-items: flex-start; gap: 10px }.section-heading .help { font-size: 12px }
  .history-empty { padding: 23px 18px; gap: 13px }.history-empty p { font-size: 13px }
  .api-section { margin-inline: 20px; padding-inline: 18px }.api-tag { font-size: 0; gap: 0 }.api-section>summary { font-size: 14px }
  footer { flex-direction: column; align-items: flex-start; gap: 15px; padding-inline: 20px }footer>p { text-align: left }
}
@media(prefers-reduced-motion:reduce) { html { scroll-behavior: auto }* { transition: none!important } }
@media(prefers-reduced-transparency:reduce) { .topbar { background: var(--bg); backdrop-filter: none } }
`;
