// Zero-dependency VS Code client connecting directly to `rgnix lsp` over stdio.
const vscode = require("vscode");
const { spawn } = require("child_process");

class RgnixLspClient {
  constructor(binaryPath, diagnostics) {
    this.binaryPath = binaryPath;
    this.diagnostics = diagnostics;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = Buffer.alloc(0);
    this.proc = null;
  }

  start() {
    this.proc = spawn(this.binaryPath, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
    this.proc.stdout.on("data", (chunk) => this.onData(chunk));
    this.proc.on("error", () => {});
    this.request("initialize", {
      processId: process.pid,
      rootUri: null,
      capabilities: {},
    }).catch(() => {});
  }

  stop() {
    if (!this.proc) return;
    try {
      this.notify("exit", {});
      this.proc.kill();
    } catch (_) {}
    this.proc = null;
  }

  send(payload) {
    if (!this.proc || !this.proc.stdin.writable) return;
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "utf8");
    this.proc.stdin.write(Buffer.concat([header, body]));
  }

  notify(method, params) {
    this.send({ jsonrpc: "2.0", method, params });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.send({ jsonrpc: "2.0", id, method, params });
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          resolve(null);
        }
      }, 3000);
    });
  }

  onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (true) {
      const sep = this.buffer.indexOf("\r\n\r\n");
      if (sep === -1) return;
      const header = this.buffer.slice(0, sep).toString("ascii");
      const match = /Content-Length:\s*(\d+)/i.exec(header);
      if (!match) return;
      const length = parseInt(match[1], 10);
      if (this.buffer.length < sep + 4 + length) return;
      const body = this.buffer.slice(sep + 4, sep + 4 + length).toString("utf8");
      this.buffer = this.buffer.slice(sep + 4 + length);
      let msg;
      try {
        msg = JSON.parse(body);
      } catch (_) {
        continue;
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        resolve(msg.result);
      } else if (msg.method === "textDocument/publishDiagnostics") {
        const uri = vscode.Uri.parse(msg.params.uri);
        const list = (msg.params.diagnostics || []).map((d) => {
          const range = new vscode.Range(
            d.range.start.line,
            d.range.start.character,
            d.range.end.line,
            Math.max(d.range.end.character, d.range.start.character + 1)
          );
          return new vscode.Diagnostic(range, d.message, vscode.DiagnosticSeverity.Error);
        });
        this.diagnostics.set(uri, list);
      }
    }
  }
}

let client;

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("rgnix-rgl");
  const bin = vscode.workspace.getConfiguration("rgnix").get("executablePath") || "rgnix";
  client = new RgnixLspClient(bin, diagnostics);
  client.start();

  const syncDoc = (doc, method) => {
    if (doc.languageId !== "rgl") return;
    if (method === "didOpen") {
      client.notify("textDocument/didOpen", {
        textDocument: {
          uri: doc.uri.toString(),
          languageId: "rgl",
          version: doc.version,
          text: doc.getText(),
        },
      });
    } else {
      client.notify("textDocument/didChange", {
        textDocument: { uri: doc.uri.toString(), version: doc.version },
        contentChanges: [{ text: doc.getText() }],
      });
    }
  };

  vscode.workspace.textDocuments.forEach((doc) => syncDoc(doc, "didOpen"));

  context.subscriptions.push(
    diagnostics,
    vscode.workspace.onDidOpenTextDocument((doc) => syncDoc(doc, "didOpen")),
    vscode.workspace.onDidChangeTextDocument((e) => syncDoc(e.document, "didChange")),
    vscode.languages.registerCompletionItemProvider(
      "rgl",
      {
        async provideCompletionItems(doc, position) {
          const items = await client.request("textDocument/completion", {
            textDocument: { uri: doc.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!Array.isArray(items)) return [];
          return items.map((i) => {
            const ci = new vscode.CompletionItem(i.label, vscode.CompletionItemKind.Function);
            ci.detail = i.detail;
            ci.documentation = new vscode.MarkdownString(i.documentation || "");
            if (i.insertText) ci.insertText = i.insertText;
            return ci;
          });
        },
      },
      "."
    ),
    vscode.languages.registerHoverProvider("rgl", {
      async provideHover(doc, position) {
        const res = await client.request("textDocument/hover", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
        });
        if (!res || !res.contents) return null;
        return new vscode.Hover(new vscode.MarkdownString(res.contents.value || ""));
      },
    }),
    vscode.languages.registerDocumentFormattingEditProvider("rgl", {
      async provideDocumentFormattingEdits(doc) {
        const edits = await client.request("textDocument/formatting", {
          textDocument: { uri: doc.uri.toString() },
        });
        if (!Array.isArray(edits)) return [];
        return edits.map((e) =>
          vscode.TextEdit.replace(
            new vscode.Range(
              e.range.start.line,
              e.range.start.character,
              e.range.end.line,
              e.range.end.character
            ),
            e.newText
          )
        );
      },
    })
  );
}

function deactivate() {
  if (client) client.stop();
}

module.exports = { activate, deactivate };
