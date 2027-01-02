// charts.js를 브라우저 없이 돌려 화면에 넣는 HTML을 모은다. 사용: node screen_html.js <결과 JSON> [text]
// text를 붙이면 HTML 대신 textContent로 넣는 글을 모은다.
const fs = require('fs'), path = require('path');
const html = [], texts = [];
// 선택 상자는 브라우저처럼 첫 항목을 고른 상태로 둔다 — 장치 상세가 그려지게.
const first = markup => ((/<option value="([^"]*)"/.exec(markup) || [])[1] || '')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
function element() {
    const own = { dataset: {}, style: {}, options: [], children: [], value: '', checked: false,
        classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
        insertAdjacentHTML: (_, text) => html.push(text), appendChild: e => e,
        querySelectorAll: () => [], querySelector: () => element() };
    return new Proxy(own, {
        get: (o, k) => k in o ? o[k] : (typeof k === 'string' && /^(on|add|remove|set|get|closest|scroll|click|focus)/.test(k) ? () => null : undefined),
        set(o, k, v) { if (k === 'innerHTML') { html.push(String(v)); o.value = first(String(v)); } if (k === 'textContent') texts.push(String(v)); o[k] = v; return true; },
    });
}
const byId = {};
global.document = {
    getElementById: id => id === 'ping-gt-card' ? null : (byId[id] = byId[id] || element()),
    querySelector: id => (byId[id] = byId[id] || element()), querySelectorAll: () => [],
    createElement: element, addEventListener() {}, body: element(),
};
global.window = Object.assign(global, { addEventListener() {}, TEXT_SECTIONS: [] });
global.Plotly = { newPlot() {}, purge() {}, react() {}, relayout() {}, Plots: { resize() {} } };
global.DATA = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const load = name => (0, eval)(fs.readFileSync(path.join(__dirname, '../static/js', name), 'utf8'));
load('retry.js');
load('charts.js');
console.log(JSON.stringify(process.argv[3] === 'text' ? texts : html));
