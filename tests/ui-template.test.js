const assert = require('assert');
const fs = require('fs');
const path = require('path');

const template = fs.readFileSync(path.join(__dirname, '..', 't.html'), 'utf8');
const match = template.match(/input="Zapp\/\{zapp_index\}\/Output\/status"[\s\S]*?outputFormat="script ([^"]+)"/);

assert(match, 'Lock status eval script was not found in t.html');

const formatStatus = new Function(`return (${match[1]});`)();

assert.strictEqual(formatStatus(0), 'UNKNOWN');
assert.strictEqual(formatStatus(1), 'CLOSED');
assert.strictEqual(formatStatus(2), 'OPENING');
assert.strictEqual(formatStatus(3), 'OPEN');
assert.strictEqual(formatStatus(4), 'CLOSING');
assert.strictEqual(formatStatus(5), 'OPEN');
assert.strictEqual(formatStatus(6), 'OPEN');
assert.strictEqual(formatStatus(7), 'OPENING');
assert.strictEqual(formatStatus(252), 'UNKNOWN');

assert(!template.includes('class="sp-d-s f-num p-hc"'), 'Lock status should not use numeric font styling');
assert(template.includes('class="sp-d-xs p-hc"'), 'Lock status should use smaller display text');
assert(template.includes('top:calc(31% - 50%e);left:calc(78% - 50%e);">Unlock'), 'Unlock hint should be near the UP button');
assert(template.includes('top:calc(84% - 50%e);left:calc(78% - 50%e);">Lock'), 'Lock hint should be near the DOWN button');
assert(template.includes('top:calc(48% - 50%e);">Lock status'), 'Lock status label should be moved up');
assert(template.includes('top:calc(56% - 50%e);'), 'Lock status value should be moved up');
assert(template.includes('top:calc(66% - 50%e);">Phase / Error'), 'Phase / Error should sit below lock status');

console.log('ui template tests ok');
