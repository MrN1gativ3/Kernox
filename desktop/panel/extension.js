import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import Shell from 'gi://Shell';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';

export default class KernoxPanel extends Extension {
    enable() {
        this._button = new PanelMenu.Button(0, 'Open Kernox alerts', true);
        this._button.add_child(new St.Icon({
            gicon: new Gio.FileIcon({file: this.dir.get_child('panel-symbolic.svg')}),
            style_class: 'system-status-icon',
        }));
        this._button.connect('button-release-event', (_actor, event) =>
            event.get_button() === 1 ? this._open() : Clutter.EVENT_PROPAGATE);
        this._button.connect('key-press-event', (_actor, event) => {
            const key = event.get_key_symbol();
            return [Clutter.KEY_Return, Clutter.KEY_KP_Enter, Clutter.KEY_space].includes(key)
                ? this._open() : Clutter.EVENT_PROPAGATE;
        });
        Main.panel.addToStatusArea(this.uuid, this._button);
    }

    _open() {
        const app = Shell.AppSystem.get_default().lookup_app('local.kernox.Dashboard.desktop');
        if (app)
            app.activate();
        else
            Main.notify('Kernox', 'Install the Kernox desktop launcher first.');
        return Clutter.EVENT_STOP;
    }

    disable() {
        this._button?.destroy();
        this._button = null;
    }
}
