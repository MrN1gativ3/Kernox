import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import {alertCursor, newPanelAlerts, readAlertSnapshot} from './alert-snapshot.js';

export default class KernoxPanel extends Extension {
    enable() {
        this._cancel = new Gio.Cancellable();
        this._button = new PanelMenu.Button(0, 'Kernox');
        this._cursor = null;
        this._highlightUntil = 0;
        this._requests = new Set();
        const panelIcon = new St.BoxLayout();
        panelIcon.add_child(new St.Icon({
            gicon: new Gio.FileIcon({file: this.dir.get_child('panel-symbolic.svg')}),
            style_class: 'system-status-icon',
        }));
        this._hit = new St.Label({text: ' •', style: 'color: #fac48b;', visible: false});
        panelIcon.add_child(this._hit);
        this._button.add_child(panelIcon);
        this._status = this._button.menu.addAction('Checking Kernox…', () => {});
        this._status.setSensitive(false);
        this._button.menu.addAction('Open dashboard', () => {
            const app = Shell.AppSystem.get_default().lookup_app('local.kernox.Dashboard.desktop');
            if (app)
                app.activate();
        });
        this._button.menu.addAction('Quit dashboard', () => {
            try {
                Gio.Subprocess.new(['/usr/local/bin/kernox-dashboard', '--quit'], Gio.SubprocessFlags.NONE);
            } catch (error) {
                Main.notify('Kernox', 'The installed dashboard could not be reached.');
            }
        });
        this._button.menu.addAction('Hide Kernox panel', () => Main.extensionManager.disableExtension(this.uuid));
        Main.panel.addToStatusArea(this.uuid, this._button);
        this._updateStatus();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 5, () => {
            this._updateStatus();
            return GLib.SOURCE_CONTINUE;
        });
    }

    _updateStatus() {
        this._read('rules', text => {
            if (text === null) {
                this._status.label.text = 'Daemon unavailable';
                return;
            }
            const active = text.split('\n').filter(line => !line.startsWith('  ') && line.endsWith('  ·  Enabled')).length;
            this._status.label.text = `${active} enabled ${active === 1 ? 'rule' : 'rules'}`;
        });
        this._read('dashboard', text => {
            if (text === null)
                return;
            const snapshot = readAlertSnapshot(text);
            const alerts = newPanelAlerts(this._cursor, snapshot);
            this._cursor = alertCursor(this._cursor, snapshot);
            for (const alert of alerts)
                Main.notify('Kernox alert', `Rule ${alert.rule} matched. Open Kernox to see the evidence.`);
            if (alerts.length) {
                this._highlightUntil = GLib.get_monotonic_time() + 15 * GLib.USEC_PER_SEC;
                this._hit.visible = true;
            }
        }, '--snapshot');
        this._hit.visible = GLib.get_monotonic_time() < this._highlightUntil;
    }

    _read(command, receive, ...args) {
        if (this._requests.has(command))
            return;
        const cancel = this._cancel;
        let process;
        try {
            process = Gio.Subprocess.new(
                ['/usr/local/bin/kernox', command, '/run/kernox/dashboard', ...args],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
        } catch (error) {
            receive(null);
            return;
        }
        this._requests.add(command);
        process.communicate_utf8_async(null, cancel, (child, result) => {
            try {
                const [, out] = child.communicate_utf8_finish(result);
                if (!cancel.is_cancelled())
                    receive(child.get_successful() ? out : null);
            } catch (error) {
                if (!cancel.is_cancelled())
                    receive(null);
            } finally {
                if (!cancel.is_cancelled())
                    this._requests.delete(command);
            }
        });
    }

    disable() {
        if (this._timer)
            GLib.source_remove(this._timer);
        this._timer = null;
        this._cancel?.cancel();
        this._requests.clear();
        this._button?.destroy();
        this._button = null;
    }
}
