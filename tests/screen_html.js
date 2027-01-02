// charts.js를 브라우저 없이 돌려 화면에 넣는 HTML을 모은다. 사용: node screen_html.js <결과 JSON>
const fs = require('fs'), path = require('path');
const html = [];
function element() {
    const own = { dataset: {}, style: {}, options: [], children: [], value: '', checked: false,
        classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
        insertAdjacentHTML: (_, text) => html.push(text), appendChild: e => e,
        querySelectorAll: () => [], querySelector: () => element() };
    return new Proxy(own, {
        get: (o, k) => k in o ? o[k] : (typeof k === 'string' && /^(on|add|remove|set|get|closest|scroll|click|focus)/.test(k) ? () => null : undefined),
        set(o, k, v) { if (k === 'innerHTML') html.push(String(v)); o[k] = v; return true; },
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
console.log(JSON.stringify(html));
