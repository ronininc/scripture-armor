// The liquid glass look for every page. It comes last in the page's stylesheet and only restyles: no layout, no
// words. Every tint is mixed from the PALETTE variables, so the owner's own colours still rule the whole surface.
// Real blur is only on the few large surfaces. Blur inside blur is slow on a small Mac, so cards inside are just tinted.
export const GLASS_STYLE = `
:root{--glass:color-mix(in srgb,var(--panel) 44%,transparent);--glass-in:color-mix(in srgb,var(--text) 5%,transparent);--glass-in-deep:color-mix(in srgb,var(--bg) 46%,transparent);--glass-edge:color-mix(in srgb,var(--text) 17%,transparent);--glass-shine:color-mix(in srgb,var(--text) 34%,transparent);--glass-gold:color-mix(in srgb,var(--gold) 15%,transparent);--glass-green:color-mix(in srgb,var(--green) 17%,transparent);
--glass-rim:inset 0 1px 0 var(--glass-shine),inset 1px 0 0 color-mix(in srgb,var(--text) 9%,transparent),inset 0 -1px 0 color-mix(in srgb,var(--text) 6%,transparent),inset 0 14px 28px -20px var(--glass-shine)}
body{background:var(--bg)}
body::before{content:"";position:fixed;inset:-12vmax;z-index:-1;pointer-events:none;background:
radial-gradient(38vmax 30vmax at 12% 14%,color-mix(in srgb,var(--gold) 34%,transparent),transparent 70%),
radial-gradient(42vmax 34vmax at 88% 8%,color-mix(in srgb,var(--emblem-knot) 30%,transparent),transparent 70%),
radial-gradient(46vmax 38vmax at 78% 82%,color-mix(in srgb,var(--green-deep) 52%,transparent),transparent 70%),
radial-gradient(30vmax 22vmax at 46% 40%,color-mix(in srgb,var(--emblem-knot) 20%,transparent),transparent 72%),
radial-gradient(26vmax 20vmax at 60% 66%,color-mix(in srgb,var(--gold) 17%,transparent),transparent 72%),
radial-gradient(36vmax 30vmax at 18% 88%,color-mix(in srgb,var(--gold-deep) 46%,transparent),transparent 70%),var(--bg)}
.panel,#view-home>.panel,.pm-pop{border:1px solid var(--glass-edge);border-radius:24px;background:linear-gradient(150deg,color-mix(in srgb,var(--text) 9%,transparent),transparent 42%),var(--glass);-webkit-backdrop-filter:blur(26px) saturate(170%);backdrop-filter:blur(26px) saturate(170%);box-shadow:var(--glass-rim),0 18px 50px var(--shadow)}
.panel{padding:20px}
#feedback:empty{margin:0;min-height:0}
.panel .panel{-webkit-backdrop-filter:none;backdrop-filter:none;background:var(--glass-in);border-radius:18px;box-shadow:var(--glass-rim)}
.pm-pop{background:linear-gradient(150deg,color-mix(in srgb,var(--text) 10%,transparent),transparent 42%),color-mix(in srgb,var(--panel) 74%,transparent)}
.pm-pop::backdrop{background:color-mix(in srgb,var(--bg) 56%,transparent);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px)}
.views{width:fit-content;max-width:100%;margin:10px auto 14px;padding:6px;gap:4px;border:1px solid var(--glass-edge);border-radius:26px;background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(170%);backdrop-filter:blur(26px) saturate(170%);box-shadow:var(--glass-rim),0 10px 30px var(--shadow)}
.views .view-btn{border:0;background:none;color:var(--muted);border-radius:20px;padding:10px 16px}
.views .view-btn:hover{color:var(--text)}
.views .view-btn.on{color:var(--text);background:var(--glass-gold);box-shadow:var(--glass-rim)}
.update-ready{display:block;margin:0 auto 14px;padding:12px 20px;border:1px solid var(--glass-edge);border-radius:999px;background:var(--glass-green);color:var(--green-text);font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.06em;cursor:pointer;box-shadow:var(--glass-rim)}.update-ready[hidden]{display:none}
.swap{width:fit-content;max-width:100%;padding:4px;gap:2px;border-radius:20px;background:var(--glass-in-deep);box-shadow:inset 0 1px 4px var(--shadow)}
.swap .swap-btn.swap-btn{border:0;border-radius:16px;padding:9px 14px}
.swap .swap-btn.swap-btn[aria-pressed=true]{background:color-mix(in srgb,var(--text) 13%,transparent);box-shadow:var(--glass-rim)}
.status-card,.crypto-card,.run-box,.roster,.status-badge,.live-page .lv-col,.terms,.review-link-bar,.pm-list .pm-row,.armor-box{border:1px solid var(--glass-edge);border-radius:18px;background:var(--glass-in);box-shadow:var(--glass-rim)}
.terminal,.review-terminal,#reviewPreview{border:1px solid var(--glass-edge);border-radius:16px;background:color-mix(in srgb,var(--term-bg) 70%,transparent);box-shadow:inset 0 2px 10px var(--shadow)}
#reviewDropzone{border-radius:18px;background:var(--glass-in)}
.pane-btn{border-radius:16px;border-color:transparent;background:none;color:var(--muted);padding:11px 14px}
.pane-btn.on{border-color:var(--glass-edge);background:var(--glass-gold);box-shadow:var(--glass-rim)}
.activate,.checkout a,.checkout button,.actions a,.actions button,#codePanel button,.run-box .run-export,.sandbox-intake button:not(.review-choose):not(.swap-btn),.live-page button:not(.swap-btn),.sealed-page button:not(.swap-btn),.phones-page button,.brain-library button,.pm-close,.pm-all button,.perm-page .pm-btn,.pm-switch,#reviewOpenLink{border:1px solid var(--glass-edge);border-radius:999px;background:var(--glass-gold);color:var(--gold-text);box-shadow:var(--glass-rim),0 4px 14px var(--shadow);transition:transform .14s,background .14s}
.activate{background:linear-gradient(180deg,color-mix(in srgb,var(--green) 82%,var(--text)),var(--green));color:var(--on-green)}
.actions button:not(.clean),.pm-switch[aria-checked=true]{background:var(--glass-green);color:var(--green-text)}
.actions .clean{background:color-mix(in srgb,var(--danger) 15%,transparent);color:var(--danger)}
.pm-switch{background:var(--glass-in-deep);color:var(--muted)}
input:not([type=checkbox]):not([type=radio]):not([type=color]):not([type=range]):not(#reviewLink):not(.review-file-input),select,textarea{padding:10px 13px;border:1px solid var(--glass-edge)!important;border-radius:14px!important;background:var(--glass-in-deep)!important;box-shadow:inset 0 1px 5px var(--shadow)}
.progress,.crow .cbar{border-radius:999px;border-color:var(--glass-edge);background:var(--glass-in-deep);overflow:hidden}.progress i,.crow .cbar i{border-radius:999px}
.crypto-row span{border-radius:999px;border-color:var(--glass-edge);background:var(--glass-green)}
.live-page .lv-ev{border-radius:12px;background:var(--glass-in)}
.dnode rect{fill:var(--glass-in);stroke:var(--glass-edge);rx:12px}
@media(prefers-reduced-motion:no-preference){button:not(:disabled):active,.checkout a:active,.actions a:active{transform:scale(.97)}}
@media(prefers-reduced-transparency:reduce),(prefers-contrast:more){body::before{display:none}:root{--glass:var(--panel);--glass-in:var(--panel-deep);--glass-in-deep:var(--input-bg);--glass-edge:var(--muted)}.panel,.views,.pm-pop,.pm-pop::backdrop{-webkit-backdrop-filter:none;backdrop-filter:none}.pm-pop{background:var(--panel)}}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){:root{--glass:var(--panel)}.pm-pop{background:var(--panel)}}
`;
