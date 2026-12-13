// A two-part response with a filesystem barrier shared with the runner.
// Fresh probes after release receive both parts immediately.
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';

const [release, address, bodySize, port] = process.argv.slice(2);
function delta(id, text) {
    return 'event: content_block_delta\ndata: ' + JSON.stringify({
        type: 'content_block_delta', response_id: id, index: 0, delta: { type: 'text_delta', text }
    }) + '\n\n';
}

createServer(async (req, res) => {
    if (req.url === '/health') return res.end('ready');
    if (req.method !== 'POST' || req.url !== '/v1/messages') {
        res.writeHead(404).end();
        return;
    }
    for await (const _ of req) { /* consume the full request body */ }
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    const id = randomUUID();
    res.write(delta(id, 'before'));
    while (!existsSync(release) && !res.destroyed) await delay(10);
    if (res.destroyed) return;
    res.write(delta(id, 'x'.repeat(Number(bodySize))));
    const stop = JSON.stringify({ type: 'message_stop', response_id: id });
    res.end('event: message_stop\ndata: ' + stop + '\n\n');
}).listen(Number(port), address);
