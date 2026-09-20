import { uiTheme } from './ui-theme.js';

export const reportStyles = `${uiTheme}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:100px}
body{margin:0;background:radial-gradient(circle,#3a342e 1px,transparent 1px) 0 0/16px 16px var(--bg);color:var(--ink);font:var(--text-body)/1.65 var(--font);-webkit-font-smoothing:antialiased}
h1,h2,h3,p{margin:0}h1,h2,h3,.brand{font-weight:500}
h1{font-size:clamp(2.5rem,4.2vw,3.625rem);line-height:1.07;letter-spacing:-.045em;font-weight:700;text-wrap:balance}
h2{font-size:1.5rem;line-height:1.3;letter-spacing:-.025em}h3{font-size:1.125rem;line-height:1.4;letter-spacing:-.015em}
button,input,select{font:inherit}button,input,select,summary,a{-webkit-tap-highlight-color:transparent}
#graph-panel>label{display:block;font-size:var(--text-ui);margin-top:12px}
#graph-panel>input,#graph-panel>select{display:block;width:100%;max-width:100%;min-height:44px;padding:10px 14px;border:1px solid var(--control-line);border-radius:6px;background:var(--surface-inset);color:var(--ink)}
#graph-evidence{overflow-wrap:anywhere}#graph-evidence p{margin-top:12px}
button{display:inline-flex;align-items:center;justify-content:center;gap:8px;border:1px solid var(--line);border-radius:999px;min-height:44px;padding:10px 18px;background:var(--surface);color:var(--ink);font-size:var(--text-ui);font-weight:500;line-height:1.5;cursor:pointer;transition:background .18s,border-color .18s}
button:hover{background:var(--surface-hover);border-color:var(--control-line)}button.primary{background:var(--action);border-color:transparent;color:var(--on-action)}button.primary:hover{background:var(--action-hover)}
button.subtle{color:var(--accent);border-color:transparent;background:transparent;padding-inline:12px}button.subtle:hover{background:var(--accent-soft)}button:disabled{opacity:.45;cursor:default}
button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,a:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--accent);outline-offset:4px}
a{color:var(--accent)}
.icon{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round;flex:none}button .icon{width:17px;height:17px}
[hidden]{display:none!important}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:fixed;left:20px;top:12px;z-index:30;transform:translateY(-200%);padding:10px 18px;border-radius:999px;color:var(--on-action);background:var(--action)}.skip-link:focus{transform:translateY(0)}
.app{width:calc(100% - 112px);max-width:1320px;margin:auto;min-height:100vh;background:var(--bg);border-inline:1px solid var(--line)}
.page{padding-inline:30px}
.topbar{position:sticky;top:0;z-index:5;min-height:88px;display:flex;align-items:center;justify-content:space-between;gap:22px;padding:18px 30px;border-bottom:1px solid var(--line);background:var(--bg)}
.brand{display:flex;align-items:center;gap:10px;white-space:nowrap;font-size:23px;letter-spacing:-.04em}.brand-mark{color:var(--accent);display:grid;place-items:center}
.brand-mark .icon{width:27px;height:31px;stroke-width:1.7}.brand-dot{color:var(--accent)}
.header-context{display:flex;align-items:center;gap:15px;margin-left:auto;color:var(--muted);font-size:11px;letter-spacing:.035em}
.header-divider{height:16px;border-left:1px solid var(--line)}.offline{display:flex;align-items:center;gap:7px;font-size:12px;letter-spacing:0;white-space:nowrap}
.status-dot{height:6px;width:6px;border-radius:50%;background:var(--low);display:inline-block;flex:none}
.actions{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}.actions button{font-size:13px;padding:10px 16px}
.new-scan{display:inline-flex;align-items:center;justify-content:center;font-size:13px;min-height:44px;padding:10px 14px;border-radius:999px;text-decoration:none;white-space:nowrap}.new-scan:hover{background:var(--accent-soft)}
.overview{position:relative;display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:0;align-items:stretch;margin:40px 0 0;border:1px solid var(--line)}
.overview::before,.overview::after,.summary-grid::before,.summary-grid::after{content:'';position:absolute;width:9px;height:9px;background:var(--bg);border:1px solid var(--control-line);z-index:1;pointer-events:none}
.overview::before,.summary-grid::before{top:-5px;left:-5px}.overview::after,.summary-grid::after{bottom:-5px;right:-5px}
.overview-copy{display:flex;flex-direction:column;justify-content:center;padding:42px 36px;min-width:0}.eyebrow{margin-bottom:22px;font-size:12px;font-weight:500;color:var(--accent);letter-spacing:.07em;text-transform:uppercase}
.project-meta{display:flex;align-items:center;gap:9px;margin-top:25px;color:var(--muted)}.project-meta .icon{width:17px;height:17px}.project-name{font-size:17px;line-height:1.5;overflow-wrap:anywhere;min-width:0}
.date-meta{display:flex;align-items:center;gap:13px;flex-wrap:wrap;margin-top:19px;font-size:var(--text-meta);color:var(--muted)}
.state-tag{display:inline-flex;align-items:center;gap:7px;color:var(--low);padding:4px 10px;background:var(--success-soft);border-radius:999px;font-size:12px}
.state-tag.partial{color:var(--medium);background:var(--warning-soft)}.state-tag.partial .status-dot{background:var(--medium)}
.risk-visual{border-left:1px solid var(--line);background:var(--surface);padding:26px 30px 22px}
.risk-topline{display:flex;align-items:center;justify-content:space-between;gap:12px;font-size:14px;font-weight:500;color:var(--ink)}
.risk-mode{color:var(--muted);border:1px dashed var(--line);padding:4px 9px;border-radius:4px;font-size:10px;letter-spacing:.07em;white-space:nowrap}
.risk-orbit{display:grid;place-items:center;padding:34px 0}
.dial{position:relative;width:188px;height:188px;border-radius:50%;padding:5px;background:conic-gradient(from 180deg,var(--risk) calc(var(--score)*1%),var(--surface-raised) 0);flex:none}
.dial::before,.dial::after{content:'';position:absolute;inset:-11px;border:1px dashed color-mix(in srgb,var(--action) 26%,transparent);border-radius:50%;pointer-events:none}.dial::after{inset:-22px;border-style:dotted;opacity:.65}
.dial-inner{height:100%;border-radius:50%;background:var(--surface);display:flex;flex-direction:column;align-items:center;justify-content:center;padding-inline:8px;text-align:center}
.score{font-size:3.625rem;font-weight:500;line-height:1;letter-spacing:-.035em;font-variant-numeric:tabular-nums lining-nums;color:var(--ink)}
.score-denominator{font-size:12px;font-weight:400;line-height:1.4;color:var(--muted);margin-top:6px}
.risk-level{color:var(--risk);font-size:15px;font-weight:500;line-height:1.4;margin-top:11px}
.risk-context{display:grid;grid-template-columns:1fr 1fr;border-top:1px solid var(--line);padding-top:13px}
.risk-context>div{text-align:center;font-size:12px;color:var(--muted)}.risk-context>div+div{border-left:1px solid var(--line)}
.risk-context strong{display:block;margin-top:2px;font-weight:500;font-size:14px;color:var(--ink);text-transform:capitalize}
.summary-grid{position:relative;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;margin-bottom:28px;border:1px solid var(--line);border-top:0}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:0;padding:28px;min-width:0}
.summary-grid>.panel{border:0;background:var(--bg)}.summary-grid>.panel+.panel{border-left:1px solid var(--line)}
.card-label{display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:var(--text-ui);color:var(--muted)}.card-label .icon{width:18px;height:18px;color:var(--muted)}
.metric-line{display:flex;align-items:baseline;gap:10px;margin-top:15px;flex-wrap:wrap}.metric{font-size:2.625rem;line-height:1.1;letter-spacing:-.035em;font-weight:500;font-variant-numeric:tabular-nums}.metric-caption{font-size:var(--text-label);color:var(--muted)}
.access-details{display:flex;gap:8px;flex-wrap:wrap;margin-top:19px}.access-details>span{font-size:12px;display:flex;align-items:center;gap:6px;border:1px dashed var(--line);padding:4px 9px;border-radius:4px;color:var(--muted)}.access-details .icon{width:13px;height:13px}
.severity-track{display:flex;gap:3px;height:5px;background:var(--surface-raised);border-radius:999px;overflow:hidden;margin:21px 0 13px}.severity-track span{height:100%;background:currentColor}
.counts{display:flex;flex-wrap:wrap;gap:5px 12px}.count{display:flex;align-items:center;gap:5px;font-size:12px;color:var(--muted)}.count b{font-weight:500;color:var(--ink);font-variant-numeric:tabular-nums}
.severity-dot{width:5px;height:5px;display:inline-block;border-radius:50%;background:currentColor;flex:none}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.coverage-lines{display:grid;gap:6px;margin-top:15px}.coverage-line{display:flex;justify-content:space-between;align-items:baseline;gap:12px;font-size:13px;color:var(--muted)}.coverage-line strong{font-weight:500;color:var(--low)}
.coverage-line:last-child strong{color:var(--ink)}.coverage-line .not-run{color:var(--muted)}
.decision{display:flex;align-items:flex-start;gap:18px;background:var(--surface);background:color-mix(in srgb,var(--risk) 5%,var(--surface));border:1px solid var(--line);border-left:3px solid var(--risk);color:var(--ink);padding:26px 28px}
.decision-icon{display:grid;place-items:center;width:44px;height:44px;border:1px solid color-mix(in srgb,var(--risk) 28%,var(--line));border-radius:4px;background:var(--surface);color:var(--risk);flex:none}.decision-icon .icon{width:24px;height:24px}
.decision-label{display:block;font-size:12px;font-weight:500;color:var(--risk);margin-bottom:5px}.decision h2{font-size:1.5rem;line-height:1.3;letter-spacing:-.025em}
.decision p{font-size:var(--text-ui);line-height:1.65;color:var(--content);margin-top:7px;max-width:900px;overflow-wrap:anywhere}
.purpose{display:flex;align-items:flex-start;gap:30px;padding:24px 6px;margin:3px 0 12px;border-bottom:1px solid var(--line)}
.purpose-label{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:var(--text-label);white-space:nowrap;padding-top:3px}.purpose-label .icon{width:17px;height:17px}
.purpose-content{min-width:0}.purpose-content>p{font-size:var(--text-ui);color:var(--content);overflow-wrap:anywhere}.source-details{font-size:var(--text-meta);color:var(--muted);margin-top:3px}
.source-details summary{cursor:pointer;width:fit-content;min-height:44px;padding-block:11px;color:var(--accent)}.source-details p{margin-top:7px;overflow-wrap:anywhere}.source-details code{font:var(--text-meta)/1.6 var(--mono)}
.navigation-band{display:flex;justify-content:center;padding:22px 0 0;scroll-margin-top:100px}
.tabs{display:flex;align-items:center;gap:4px;background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:5px;max-width:100%}
.tabs button{background:transparent;border:0;border-radius:999px;padding:11px 17px;white-space:nowrap;color:var(--muted);gap:8px;font-size:14px}
.tabs button:hover{color:var(--ink);background:var(--surface-hover)}.tabs button[aria-selected=true]{color:var(--on-action);background:var(--action)}
.tabs button .icon{width:17px;height:17px}.nav-count{border-radius:999px;background:var(--surface-raised);color:var(--content);padding:1px 6px;min-width:22px;text-align:center;font-size:11px;line-height:1.7}.tabs button[aria-selected=true] .nav-count{background:#00000014;color:var(--on-action)}
.tabpanel{padding:30px 0 10px;min-width:0;min-height:250px}.section-head{display:flex;align-items:center;justify-content:space-between;gap:22px;margin:0 0 22px;padding-inline:5px;flex-wrap:wrap}
.section-heading{display:flex;align-items:center;gap:10px}.section-number{font-size:12px;color:var(--muted);background:var(--surface-soft);border-radius:999px;padding:3px 9px}.subtitle{font-size:var(--text-ui);color:var(--muted);margin-top:6px;line-height:1.7}
.meta,.muted{color:var(--muted)}.meta{font-size:var(--text-meta);overflow-wrap:anywhere}.small{font-size:var(--text-ui)}.mono{font:var(--text-meta)/1.7 var(--mono)}
.filters{display:flex;align-items:center;gap:9px;flex-wrap:wrap}.search-box{position:relative;min-width:0}.search-box>.icon{position:absolute;left:14px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--muted);pointer-events:none}
.filters input,.filters select{border:1px solid var(--control-line);border-radius:6px;background:var(--surface-inset);color:var(--ink);font-size:var(--text-ui);min-height:44px;padding:10px 14px;min-width:0}
.filters input{padding-left:39px;width:230px}.filters input::placeholder{color:var(--placeholder)}.filters select{padding-right:25px;max-width:180px;cursor:pointer}
.finding{border:1px solid var(--line);border-radius:0;background:var(--surface);margin:0 0 12px;overflow:hidden}.finding[open]{border-color:var(--control-line);border-left:3px solid var(--finding-color)}
.finding summary{list-style:none;display:flex;align-items:center;gap:18px;cursor:pointer;padding:22px 24px;transition:background .18s}.finding summary::-webkit-details-marker{display:none}.finding summary:focus-visible{outline-offset:-4px}
.finding summary:hover{background:var(--surface-soft)}.finding[open] summary{background:var(--surface-soft);border-bottom:1px solid var(--line)}
.badge{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid currentColor;border-color:color-mix(in srgb,currentColor 26%,var(--surface));border-radius:999px;font-size:12px;font-weight:500;padding:4px 9px;line-height:1.4;text-transform:capitalize;white-space:nowrap;background:var(--surface);background:color-mix(in srgb,currentColor 7%,var(--surface))}
.finding-name{min-width:0;flex:1}.finding-name strong{display:block;font-size:17px;font-weight:500;line-height:1.5;overflow-wrap:anywhere}.finding-location{display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-size:12px;color:var(--muted);margin-top:5px}
.finding-location .icon{width:13px;height:13px}.finding-location code{font:inherit;font-family:var(--mono);overflow-wrap:anywhere}.separator{color:var(--muted)}.source-label{text-transform:capitalize}
.chevron{width:17px;height:17px;color:var(--muted);transition:transform .18s}.finding[open] .chevron{transform:rotate(180deg);color:var(--accent)}
.finding-body{padding:25px}.finding-description{font-size:var(--text-body);color:var(--content);line-height:1.7;margin-bottom:22px;overflow-wrap:anywhere}
.finding-detail-grid{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(230px,1fr);gap:20px;align-items:start}
.code-panel{background:var(--surface-inset);border:1px solid var(--line);border-radius:0;min-width:0;overflow:hidden}
.code-heading{display:flex;align-items:center;justify-content:space-between;gap:15px;border-bottom:1px solid var(--line);padding:11px 16px;color:var(--muted);font-size:12px}.code-heading .file{font-family:var(--mono);overflow-wrap:anywhere}.code-heading .label{color:var(--muted);font-size:11px;font-weight:500;letter-spacing:.05em}
pre{font:var(--text-code)/1.75 var(--mono);color:var(--code);white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:18px;tab-size:2}pre code{font:inherit}
.remediation{display:flex;align-items:flex-start;gap:12px;padding:19px;border:1px dashed color-mix(in srgb,var(--accent) 30%,var(--line));background:var(--accent-soft)}.remediation>.icon{color:var(--accent);width:18px;height:18px;margin-top:3px}
.remediation strong{color:var(--accent);font-size:var(--text-ui);font-weight:500}.remediation p{font-size:var(--text-ui);line-height:1.7;color:var(--content);margin-top:7px;overflow-wrap:anywhere}
.find-meta{border-top:1px solid var(--line);margin-top:23px;padding-top:15px;display:flex;gap:8px 23px;flex-wrap:wrap;color:var(--muted);font-size:12px}.find-meta span{overflow-wrap:anywhere;min-width:0}.find-meta b{font-weight:500;color:var(--content);padding-left:5px}.find-meta .rule-id{font-family:var(--mono);color:var(--accent)}
.empty{display:flex;flex-direction:column;align-items:center;text-align:center;padding:44px 24px;border:1px dashed var(--line);background:var(--surface);grid-column:1/-1}.empty-icon{width:52px;height:52px;display:grid;place-items:center;background:var(--accent-soft);color:var(--accent);border:1px solid var(--line);border-radius:4px;margin-bottom:18px}
.empty p{max-width:560px;font-size:var(--text-ui);color:var(--muted);margin-top:8px}
.cap-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:20px}.cap-card{padding:24px}.cap-heading{display:flex;align-items:center;gap:12px;margin-bottom:18px}.cap-heading h3{text-transform:capitalize}
.cap-icon{width:42px;height:42px;display:grid;place-items:center;border:1px dashed var(--line);border-radius:4px;color:var(--accent);background:var(--accent-soft);flex:none}.evidence{padding:15px 0;border-top:1px solid var(--line)}.evidence p{font-size:var(--text-ui);color:var(--content);overflow-wrap:anywhere;margin-bottom:5px}
.table-wrap{border:1px solid var(--line);border-radius:0;overflow-x:auto;background:var(--surface)}table{width:100%;border-collapse:collapse;text-align:left;font-size:var(--text-ui);line-height:1.65}
th{background:var(--surface-soft);font-size:12px;color:var(--muted);font-weight:500;padding:14px 18px;white-space:nowrap}td{padding:18px;border-top:1px solid var(--line);vertical-align:top;color:var(--content);max-width:420px;overflow-wrap:anywhere}
td:first-child{color:var(--ink)}tbody tr:hover{background:var(--surface-soft)}.table-note{font-size:12px;color:var(--muted);margin:8px 0 0}
.stack>*+*{margin-top:24px}.stack>.section-head:first-child{margin-top:0}.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}
.notice{display:flex;align-items:flex-start;gap:14px;padding:23px 25px;border:1px solid color-mix(in srgb,var(--accent) 28%,var(--line));background:var(--accent-soft);color:var(--content)}.notice>.icon{color:var(--accent);margin-top:3px}.notice strong{font-size:var(--text-body);font-weight:500;color:var(--ink)}.notice p{font-size:var(--text-ui);line-height:1.7;margin-top:6px;overflow-wrap:anywhere}
.runtime-panel .metric{margin:18px 0 10px}.runtime-panel .metric span{font-size:var(--text-ui);color:var(--muted);letter-spacing:0;font-weight:400}.runtime-panel>p{font-size:var(--text-ui);color:var(--muted)}.unavailable-metric{font-size:2.5rem;line-height:1.1;color:var(--muted);margin:18px 0 10px}
.rule-bars{margin-top:23px}.bar{margin:0 0 18px}.bar-header{display:flex;align-items:center;justify-content:space-between;gap:15px;font-size:var(--text-meta);color:var(--muted);margin-bottom:7px}.bar-header span{font-family:var(--mono);overflow-wrap:anywhere;min-width:0}.bar-header b{color:var(--accent);font-weight:500;white-space:nowrap}
.bar-track{height:5px;border-radius:999px;background:var(--surface-raised);overflow:hidden}.bar-track i{height:100%;display:block;background:var(--accent);border-radius:inherit}
.score-math{border-top:1px solid var(--line);padding-top:18px;margin-top:23px;display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;font-size:var(--text-meta);color:var(--muted)}.score-math strong{color:var(--ink);font-weight:500}
.limitations{padding-left:20px;font-size:var(--text-ui);color:var(--muted);line-height:1.75;margin:18px 0 0}.limitations li+li{margin-top:10px}
.footer{display:flex;align-items:center;justify-content:space-between;gap:24px;margin-top:38px;padding:28px 4px 36px;border-top:1px solid var(--line)}.footer-brand{display:flex;align-items:center;gap:9px;font-weight:500;letter-spacing:.08em;font-size:13px}
.footer-brand .icon{color:var(--accent);width:19px;height:21px}.footer p{color:var(--muted);font-size:12px;margin-top:8px}.footer-meta{text-align:right;color:var(--muted);font-size:12px;max-width:55%}.footer-id{display:block;margin-top:6px;font:12px/1.6 var(--mono);overflow-wrap:anywhere}
.tabs{overflow-x:auto;scroll-padding-inline:6px}.tabs button{flex:none}
.ai-state{display:inline-flex;align-items:center;border:1px solid var(--line);border-radius:999px;padding:5px 11px;font-size:12px;color:var(--muted);background:var(--surface-soft)}
.ai-completed{color:var(--low);background:var(--success-soft)}.ai-partial,.ai-unavailable{color:var(--medium);background:var(--warning-soft)}.ai-failed{color:var(--critical);background:var(--danger-soft)}
.ai-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;margin:0;border:1px solid var(--line);background:var(--surface)}
.ai-metrics>div{padding:22px;min-width:0}.ai-metrics>div+div{border-left:1px solid var(--line)}.ai-metrics dt{font-size:13px;color:var(--muted);margin-bottom:12px}
.ai-metrics dd{font-size:24px;line-height:1.3;margin:0;font-weight:500;overflow-wrap:anywhere}.ai-metrics dd span{font-size:14px;color:var(--muted);font-weight:400}.ai-metrics .ai-model{font-size:20px}
.ai-metrics .ai-metric-detail{font-size:12px;color:var(--muted);line-height:1.7;margin-top:10px;font-weight:400;overflow-wrap:anywhere}

@media(max-width:1150px){
.app{width:calc(100% - 48px)}.page{padding-inline:20px}.header-context{display:none}.topbar{min-height:72px;padding-inline:20px}
.overview-copy{padding:34px 28px}.panel{padding:23px}.tabs button{padding-inline:12px}.tabs button .icon{display:none}
.section-head{align-items:flex-start}.finding-detail-grid{grid-template-columns:minmax(0,1.2fr) minmax(220px,1fr)}
}
@media(max-width:900px){
.app{width:calc(100% - 40px)}.metric-caption{font-size:13px}.panel{padding:22px}
.overview{grid-template-columns:1fr 1fr}.overview-copy{padding:28px 22px}.risk-visual{padding:22px}.risk-mode{font-size:9px}
.tabs button{font-size:13px;padding-inline:10px}.finding-detail-grid{grid-template-columns:1fr}.cap-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.filters{flex-basis:100%}.search-box{flex:1}.filters input{width:100%}
}
@media(max-width:700px){
.ai-metrics{grid-template-columns:1fr}.ai-metrics>div+div{border-left:0;border-top:1px solid var(--line)}
.page{padding-inline:16px}.topbar{flex-wrap:wrap;padding:12px 16px;gap:10px}.brand{font-size:21px}.brand-mark .icon{width:24px;height:28px}
.actions button{padding-inline:12px}.actions #print{width:44px;padding-inline:0}.actions #print span{display:none}
.overview{grid-template-columns:minmax(0,1fr);margin-top:24px}.overview-copy{padding:28px}h1{font-size:44px}.eyebrow{margin-bottom:14px}
.risk-visual{display:grid;grid-template-columns:1fr 1fr;column-gap:22px;align-items:center;padding:23px;border-left:0;border-top:1px solid var(--line)}
.risk-topline{grid-column:1/-1}.risk-orbit{padding:32px 0 19px}.dial{width:164px;height:164px}.score{font-size:3.125rem}
.risk-context{grid-template-columns:1fr;border-top:0;padding-top:19px;gap:13px}.risk-context>div{text-align:left}.risk-context>div+div{border-left:0;border-top:1px solid var(--line);padding-top:13px}
.summary-grid{grid-template-columns:1fr}.summary-grid>.panel{display:grid;grid-template-columns:1fr 1.1fr;gap:0 20px;align-items:center;padding:23px}.summary-grid>.panel+.panel{border-left:0;border-top:1px solid var(--line)}.summary-grid .card-label{grid-column:1/-1}
.metric-line{margin-top:14px}.metric{font-size:2.25rem}.summary-grid>.panel:nth-child(2) .metric-line{grid-row:2 / 4}.severity-track{grid-column:2;grid-row:2;align-self:end;margin:18px 0 10px}.counts{grid-column:2;grid-row:3;padding-top:0;align-self:start}
.access-details,.coverage-lines{margin-top:13px}.summary-grid .metric-line{align-items:flex-start;flex-direction:column;gap:5px}
.decision{padding:23px;gap:14px}.decision h2{font-size:22px}.purpose{flex-direction:column;gap:10px;padding:24px 4px}
.navigation-band{justify-content:flex-start}.tabs{overflow-x:auto;padding:6px;scroll-padding-inline:6px}.tabs button{min-height:44px;flex:none;font-size:13px}
.two-col{grid-template-columns:1fr}.finding summary{padding:20px;gap:12px}.finding-body{padding:22px}.finding-name strong{font-size:16px}.finding-location{font-size:12px}
.cap-grid{gap:14px}.cap-card{padding:20px}.cap-heading{flex-wrap:wrap}
}
@media(max-width:480px){
.app{width:calc(100% - 24px)}.page{padding-inline:12px}.topbar{position:relative;justify-content:center;padding:17px 12px 15px;gap:14px}.actions{justify-content:center;gap:8px;width:100%}
.actions button{font-size:13px}.new-scan{padding-inline:10px}.actions #print span{display:inline}.actions #print{width:auto;padding-inline:12px}.actions #print .icon{display:none}
.overview{margin-top:20px}.overview-copy{padding:24px 20px}h1{font-size:40px}.project-name{font-size:15px}.date-meta{gap:10px;font-size:12px}
.risk-visual{display:block;padding:21px 18px}.risk-topline{font-size:13px}.risk-mode{font-size:9px}.dial{width:170px;height:170px}.score{font-size:3.25rem}.risk-level{font-size:14px}
.risk-orbit{padding:34px 0}.risk-context{grid-template-columns:1fr 1fr;gap:0;border-top:1px solid var(--line);padding-top:13px}.risk-context>div{text-align:center}.risk-context>div+div{border-top:0;border-left:1px solid var(--line);padding-top:0}
.summary-grid>.panel{padding:22px 20px;gap:0 14px}.metric-caption{font-size:12px}.counts{gap:5px 9px}.coverage-line{font-size:12px}
.decision{padding:22px 20px;flex-direction:column;gap:14px}.decision p{font-size:14px}
.section-head{padding-inline:2px}.section-head h2{font-size:23px}.filters{gap:8px}.search-box{flex-basis:100%}.filters input,.filters select{font-size:16px}.filters select{flex:1;max-width:none}
.finding summary{flex-wrap:wrap;gap:12px;padding:19px}.finding-name{flex-basis:100%;order:2}.finding summary>.badge{margin-right:auto}.finding summary>.chevron{margin-left:auto}
.finding-body{padding:20px}.finding-description{font-size:15px}.code-heading{flex-wrap:wrap;gap:5px}.finding-detail-grid{gap:15px}.remediation{padding:17px}
.cap-grid{grid-template-columns:1fr}.cap-heading{flex-wrap:nowrap}.notice{padding:21px 19px}.notice p{font-size:14px}
.footer{flex-direction:column;align-items:flex-start;gap:18px}.footer-meta{max-width:100%;text-align:left}
}
@media(max-width:350px){
.actions{gap:4px}.actions button,.new-scan{padding-inline:9px;font-size:12px}.dial{width:154px;height:154px}.score{font-size:3rem}
.summary-grid>.panel{grid-template-columns:1fr}.summary-grid .card-label{grid-column:auto}.summary-grid>.panel:nth-child(2) .metric-line,.severity-track,.counts{grid-column:auto;grid-row:auto}.counts{padding-top:0}.severity-track{margin-bottom:12px}
}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}
@media(prefers-reduced-transparency:reduce){.topbar{background:var(--bg);backdrop-filter:none}}

@media print{
.ai-metrics{grid-template-columns:repeat(3,minmax(0,1fr));break-inside:avoid}.ai-metrics>div{padding:14px}.ai-metrics>div+div{border-left:1px solid var(--line);border-top:0}.ai-state{color:#333;background:white}
#visible-count,.finding~#no-match{display:none!important}
:root{color-scheme:light;--bg:#fff;--surface:#fff;--surface-soft:#f5f5f5;--surface-raised:#ddd;--surface-hover:#eee;--surface-inset:#f5f5f5;--ink:#111;--muted:#444;--subtle:#555;--content:#333;--code:#111;--line:#ccc;--control-line:#aaa;--accent:#235687;--accent-hover:#19466f;--action:#235687;--accent-soft:#f2f5f8;--success-soft:#eef4f0;--warning-soft:#f8f4ea;--danger-soft:#f8eeee;--critical:#9f2030;--high:#944009;--medium:#715300;--low:#20683d;--info:#5e527d}
*{box-shadow:none!important;text-shadow:none!important;transition:none!important}
body{background:white;color:#111;font-size:11pt}.app{width:100%;max-width:none;border:0}.page{padding:0}.topbar,.navigation-band,.filters,.skip-link,.overview::before,.overview::after,.summary-grid::before,.summary-grid::after,.dial::before,.dial::after{display:none!important}
.overview{grid-template-columns:1fr 1fr;margin:0 0 15px;gap:20px;border:0}.overview-copy{padding:0}h1{font-size:26pt}.project-name{font-size:11pt}
.risk-visual{display:block;padding:12px;background:white;border-color:#bbb;border-radius:12px}.risk-orbit{padding:12px 0}.dial{width:136px;height:136px;print-color-adjust:exact;-webkit-print-color-adjust:exact}.dial-inner{background:white}.score{font-size:32pt}.risk-context{display:none}
.summary-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;border:0}.summary-grid>.panel,.summary-grid>.panel+.panel{display:block;padding:14px;border:1px solid #ccc;border-radius:0}.metric{font-size:25pt}.counts{padding-top:0}
.panel,.finding,.notice,.remediation,.table-wrap{background:white;border:1px solid #ccc;break-inside:avoid;color:#111}
.decision{background:white;color:#111;border-color:#bbb;padding:15px;flex-direction:row}.decision-label,.decision-icon{color:#333}.purpose{padding:15px 0;flex-direction:row;gap:18px}
.tabpanel[hidden],.finding[hidden]{display:block!important}.tabpanel{padding:20px 0 0;min-height:0}.finding-body{display:block!important}.section-head{display:block}.finding{margin-bottom:14px;border-radius:8px}
.finding summary,.finding[open] summary{background:#f6f6f6;border-color:#ddd;padding:12px;flex-wrap:nowrap}.finding-name{order:0;flex-basis:auto}.finding summary>.chevron{display:none}.finding-body{padding:14px}
.finding-detail-grid,.two-col{grid-template-columns:1fr 1fr}.code-panel,.code-heading,pre{background:#f5f5f5;color:#111;border-color:#ccc}.code-heading .label{color:#444}.badge{background:white}.table-wrap{overflow:visible}th{background:#eee;color:#333}td,td:first-child{color:#222}
.cap-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.cap-icon,.empty,.empty-icon{background:white;color:#444;border-color:#ccc}.cap-heading{flex-wrap:nowrap}.coverage-line strong,.coverage-line .not-run{color:#333}.bar-track{background:#ddd}.bar-track i{background:#555}
.footer{padding:20px 0;margin-top:20px;flex-direction:row}.footer-meta{text-align:right;max-width:55%}
}
`;
