// TLS terminator in front of the origin's model API mock, which only speaks plain HTTP: every TLS
// connection accepted on <host>:<port> is decrypted and piped byte for byte to
// <target-host>:<target-port>. Each direction is closed on its own: a side that finishes sending
// (a close_notify from the client, a FIN from the mock) finishes the other side's sending once
// what it sent is through, and the connection is gone once both directions are. An error on
// either side destroys the other, so an abrupt failure stays abrupt.
//
//   node tls-terminator.js <host> <port> <cert.pem> <key.pem> <target-host> <target-port>
//
// Logs a line once listening, one per connection once both its sides are gone, and one per failed
// handshake or connection error.
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const tls = require('node:tls');

const [host, port, cert, key, targetHost, targetPort] = process.argv.slice(2);
const target = `${targetHost}:${targetPort}`;
const log = (message) => console.log(`tls-terminator: ${message}`);
const reason = (err) => err.code || err.message;
let connections = 0;

const server = tls.createServer(
  {
    cert: fs.readFileSync(cert),
    key: fs.readFileSync(key),
    ALPNProtocols: ['http/1.1'],
    allowHalfOpen: true,
  },
  (socket) => {
    const id = ++connections;
    const peer = `${socket.remoteAddress}:${socket.remotePort}`;
    let closed = 0;
    const report = () => {
      if (++closed === 2) {
        log(`#${id} ${peer}: ${socket.bytesRead} B up, ${socket.bytesWritten} B down`);
      }
    };
    const upstream = net.connect({
      host: targetHost,
      port: Number(targetPort),
      allowHalfOpen: true,
    });
    socket.pipe(upstream).pipe(socket);
    socket.on('error', (err) => {
      log(`#${id} ${peer}: ${reason(err)}`);
      upstream.destroy();
    });
    upstream.on('error', (err) => {
      log(`#${id} ${target}: ${reason(err)}`);
      socket.destroy();
    });
    socket.on('close', report);
    upstream.on('close', report);
  },
);

server.on('tlsClientError', (err, socket) => {
  log(`handshake with ${socket.remoteAddress ?? 'a vanished peer'} failed: ${reason(err)}`);
});
server.listen(Number(port), host, () => {
  log(`listening on ${host}:${port}, forwarding to ${target}`);
});
