import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';

export default class KernoxPanel extends Extension {
    enable() {
        this._cancel = new Gio.Cancellable();
        this._button = new PanelMenu.Button(0, 'Kernox');
        this._button.add_child(new St.Icon({
            gicon: new Gio.FileIcon({file: this.dir.get_child('panel-symbolic.svg')}),
            style_class: 'system-status-icon',
        }));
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
        if (this._pending)
            return;
        const cancel = this._cancel;
        let process;
        try {
            process = Gio.Subprocess.new(
                ['/usr/local/bin/kernox', 'rules', '/run/kernox/dashboard'],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
        } catch (error) {
            this._status.label.text = 'Kernox unavailable';
            return;
        }
        this._pending = true;
        process.communicate_utf8_async(null, cancel, (child, result) => {
            try {
                const [, out] = child.communicate_utf8_finish(result);
                if (!cancel.is_cancelled()) {
                    const active = out.split('\n').filter(line => line.endsWith('  ·  Enabled')).length;
                    this._status.label.text = child.get_successful()
                        ? `${active} enabled ${active === 1 ? 'rule' : 'rules'}`
                        : 'Daemon unavailable';
                }
            } catch (error) {
                if (!cancel.is_cancelled())
                    this._status.label.text = 'Daemon unavailable';
            } finally {
                if (!cancel.is_cancelled())
                    this._pending = false;
            }
        });
    }

    disable() {
        if (this._timer)
            GLib.source_remove(this._timer);
        this._timer = null;
        this._cancel?.cancel();
        this._pending = false;
        this._button?.destroy();
        this._button = null;
    }
}
