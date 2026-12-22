export function readAlertSnapshot(text) {
    const [header, ...rows] = text.split('\n');
    const [schema, instance] = header.split('\t');
    if (schema !== 'kernox-alerts-v1' || !/^[0-9]+$/.test(instance))
        throw new Error('Unexpected Kernox alert snapshot');

    const alerts = [];
    for (const row of rows) {
        const [kind, sequence, rule, , , receipt] = row.split('\t');
        if (!['alert', 'web-alert', 'signed-alert'].includes(kind))
            continue;
        if (!/^[0-9]+$/.test(sequence) || !/^[0-9]+$/.test(receipt) ||
            !/^[A-Za-z0-9._-]{1,63}$/.test(rule))
            throw new Error('Invalid Kernox alert identity');
        const alert = {sequence: BigInt(sequence), rule, receipt: BigInt(receipt)};
        if (alert.sequence <= 0n || (alerts.length && alert.sequence <= alerts.at(-1).sequence))
            throw new Error('Unordered Kernox alerts');
        alerts.push(alert);
    }
    return {instance, alerts};
}

export function newPanelAlerts(previous, current) {
    if (!previous)
        return [];

    // The daemon retains alerts on restart, so use the receipt to avoid replaying its history.
    if (previous.instance !== current.instance)
        return current.alerts.filter(alert => alert.receipt > previous.receipt);

    return current.alerts.filter(alert => alert.sequence > previous.sequence);
}

export function alertCursor(previous, current) {
    const latest = current.alerts.at(-1)?.sequence ?? 0n;
    const previousSequence = previous?.instance === current.instance ? previous.sequence : 0n;
    return {
        instance: current.instance,
        sequence: latest > previousSequence ? latest : previousSequence,
        receipt: current.alerts.reduce((newest, alert) =>
            alert.receipt > newest ? alert.receipt : newest, previous?.receipt ?? 0n),
    };
}
