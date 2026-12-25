/**
 * Browser access over Docker Compose exec. Both application containers stay
 * unpublished on an internal bridge. Only Mac loopback listens.
 */
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { spawn } = require("node:child_process");

const pidFile = path.join(__dirname, ".relay.pid");
const compose = ["compose", "--project-name", "purpleledger-store", "-f", "compose.yaml"];
const connector = [
  "import os,socket,threading",
  "sock=socket.create_connection(('127.0.0.1',8000))",
  "def forward():",
  "    try:",
  "        while data:=os.read(0,65536): sock.sendall(data)",
  "        sock.shutdown(socket.SHUT_WR)",
  "    except OSError: pass",
  "threading.Thread(target=forward,daemon=True).start()",
  "try:",
  "    while data:=sock.recv(65536): os.write(1,data)",
  "except OSError: pass",
  "finally: sock.close()",
].join("\n");

const children = new Set();
const clients = new Set();
const servers = [];
let stopping = false;

function stop(status = 0) {
  if (stopping) return;
  stopping = true;
  for (const client of clients) client.destroy();
  for (const child of children) child.kill();
  for (const server of servers) server.close();
  try {
    if (fs.readFileSync(pidFile, "utf8").trim() === String(process.pid)) fs.unlinkSync(pidFile);
  } catch {}
  process.exitCode = status;
}

try {
  fs.writeFileSync(pidFile, `${process.pid}\n`, {flag: "wx", mode: 0o600});
} catch {
  console.error("A relay PID file exists. Stop the existing store relay first.");
  process.exit(1);
}

for (const [port, service] of [[8800, "store-vulnerable"], [8801, "store-control"]]) {
  const server = net.createServer(client => {
    clients.add(client);
    const child = spawn("docker", [...compose, "exec", "-T", "-u", "10001:10001",
      service, "python", "-c", connector], {cwd: __dirname, stdio:["pipe","pipe","ignore"]});
    children.add(child);
    const cleanup = () => {
      children.delete(child);
      clients.delete(client);
      client.destroy();
      child.stdin.destroy();
      child.kill();
    };
    client.pipe(child.stdin);
    child.stdout.pipe(client);
    child.on("error", cleanup);
    child.on("exit", cleanup);
    client.on("close", cleanup);
    client.on("error", cleanup);
    child.stdin.on("error", cleanup);
  });
  servers.push(server);
  server.maxConnections = 32;
  server.on("error", error => { console.error(error.message); stop(1); });
  server.listen(port, "127.0.0.1", () => {
    console.log(service + ": http://127.0.0.1:" + port);
  });
}
process.on("SIGINT", () => stop());
process.on("SIGTERM", () => stop());
