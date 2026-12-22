import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const source = readFileSync(new URL('../desktop/panel/alert-snapshot.js', import.meta.url), 'utf8');
const {alertCursor, newPanelAlerts, readAlertSnapshot} =
    await import(`data:text/javascript,${encodeURIComponent(source)}`);

const row = (id, rule, receipt) => `signed-alert\t${id}\t${rule}\t1\t5\t${receipt}\t10\t10\t0\t1\n`;
const snapshot = (instance, rows) => readAlertSnapshot(`kernox-alerts-v1\t${instance}\t8\n${rows}`);
const initial = snapshot(1, row('9007199254740993', 'web-shell', 20));
let cursor = alertCursor(null, initial);
assert.deepEqual(newPanelAlerts(null, initial), []);
assert.deepEqual(newPanelAlerts(cursor, initial), []);

const update = snapshot(1,
    row('9007199254740993', 'web-shell', 20) +
    row('9007199254740994', 'CVE-2026-145930', 21));
assert.deepEqual(newPanelAlerts(cursor, update).map(alert => alert.rule), ['CVE-2026-145930']);
cursor = alertCursor(cursor, update);
cursor = alertCursor(cursor, snapshot(1, ''));
assert.deepEqual(newPanelAlerts(cursor, update), []);

const restarted = snapshot(2, row('9007199254740994', 'CVE-2026-145930', 21));
assert.deepEqual(newPanelAlerts(cursor, restarted), []);
const reset = snapshot(3, row('1', 'web-shell', 22));
assert.deepEqual(newPanelAlerts(cursor, reset).map(alert => alert.rule), ['web-shell']);
assert.throws(() => readAlertSnapshot('unrecognized output'));
