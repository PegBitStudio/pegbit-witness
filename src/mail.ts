/**
 * Sending email, for invitation and password-reset links.
 *
 * Optional. Without it an administrator copies the link and sends it any way
 * they like. With it Witness sends the link itself. Works with any ordinary
 * mail service (Zoho, Google Workspace, Microsoft 365, Amazon SES, a company
 * relay): they all speak SMTP.
 *
 *   WITNESS_SMTP_URL   smtps://user:password@smtp.example.com:465   (TLS from the start)
 *                      smtp://user:password@smtp.example.com:587    (upgrades with STARTTLS)
 *   WITNESS_MAIL_FROM  "PegBit Witness <witness@example.com>"
 *
 * No dependencies: a small SMTP client over node:net and node:tls.
 */
import net from "node:net";
import tls from "node:tls";
import nodeCrypto from "node:crypto";

export interface MailConfig {
  /** smtps://user:pass@host:465 or smtp://user:pass@host:587 */
  readonly url: string;
  /** The From line, e.g. `PegBit Witness <witness@example.com>`. */
  readonly from: string;
  /** Milliseconds to wait for each reply. Default 15000. */
  readonly timeoutMs?: number;
}

export interface MailMessage {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
}

export function mailFromEnv(env: NodeJS.ProcessEnv = process.env): MailConfig | undefined {
  if (!env.WITNESS_SMTP_URL) return undefined;
  if (!env.WITNESS_MAIL_FROM) throw new Error("WITNESS_SMTP_URL is set but WITNESS_MAIL_FROM is not: say who the email is from");
  return { url: env.WITNESS_SMTP_URL, from: env.WITNESS_MAIL_FROM };
}

/** Returns a problem with the settings, or null. Never includes the password. */
export function mailConfigProblem(cfg: MailConfig): string | null {
  let u: URL;
  try { u = new URL(cfg.url); } catch { return "WITNESS_SMTP_URL is not a valid address"; }
  if (u.protocol !== "smtps:" && u.protocol !== "smtp:") return "WITNESS_SMTP_URL must start with smtps:// or smtp://";
  if (!u.hostname) return "WITNESS_SMTP_URL needs a host";
  if (!addressOf(cfg.from)) return "WITNESS_MAIL_FROM needs an email address";
  return null;
}

const oneLine = (s: string) => String(s ?? "").replace(/[\r\n]+/g, " ").trim();
const addressOf = (s: string) => /<([^<>\s]+@[^<>\s]+)>/.exec(s)?.[1] ?? (/^[^\s<>]+@[^\s<>]+$/.test(s.trim()) ? s.trim() : "");
const isLocal = (host: string) => host === "localhost" || host === "::1" || host === "[::1]" || host.startsWith("127.");

/** One SMTP conversation: connect, sign in, send one message, quit. Throws with a plain reason on failure. */
export async function sendMail(cfg: MailConfig, msg: MailMessage): Promise<void> {
  const problem = mailConfigProblem(cfg);
  if (problem) throw new Error(problem);
  const u = new URL(cfg.url);
  const implicitTls = u.protocol === "smtps:";
  const host = u.hostname;
  const port = Number(u.port || (implicitTls ? 465 : 587));
  const timeoutMs = cfg.timeoutMs ?? 15_000;
  const from = addressOf(cfg.from);
  const to = addressOf(oneLine(msg.to));
  if (!to) throw new Error("The recipient is not an email address");

  let socket: net.Socket = implicitTls ? tls.connect({ host, port, servername: host }) : net.connect({ host, port });
  let buffer = "";
  let waiting: ((line: string) => void) | null = null;
  let failed: Error | null = null;
  const onData = (chunk: Buffer) => {
    buffer += chunk.toString("utf-8");
    pump();
  };
  const pump = () => {
    // A reply is complete at a line whose 4th character is a space ("250 OK", after any "250-..." lines).
    const m = /^(?:\d{3}-[^\n]*\n)*\d{3}(?: [^\n]*)?\n/.exec(buffer);
    if (m && waiting) {
      const w = waiting;
      waiting = null;
      buffer = buffer.slice(m[0].length);
      w(m[0]);
    }
  };
  const attach = (s: net.Socket) => {
    s.on("data", onData);
    s.on("error", (e) => { failed = e; waiting?.(""); });
    s.on("close", () => { failed ??= new Error("The mail server closed the connection"); waiting?.(""); });
  };
  attach(socket);

  const reply = (expect: number, what: string) => new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => { waiting = null; reject(new Error(`The mail server did not answer (${what})`)); }, timeoutMs);
    waiting = (text) => {
      clearTimeout(timer);
      if (!text) { reject(new Error(`Could not reach the mail server (${what}): ${failed?.message ?? "connection lost"}`)); return; }
      const code = Number(text.trim().split("\n").pop()!.slice(0, 3));
      if (Math.floor(code / 100) !== Math.floor(expect / 100)) { reject(new Error(`The mail server refused (${what}): ${text.trim().split("\n").pop()}`)); return; }
      resolve(text);
    };
    pump();
  });
  const send = (line: string) => { socket.write(line + "\r\n"); };

  try {
    await reply(220, "greeting");
    send("EHLO witness.local");
    let hello = await reply(250, "hello");
    if (!implicitTls) {
      if (/STARTTLS/i.test(hello)) {
        send("STARTTLS");
        await reply(220, "starting TLS");
        socket.removeAllListeners("data");
        const secure = tls.connect({ socket, servername: host });
        await new Promise<void>((resolve, reject) => { secure.once("secureConnect", resolve); secure.once("error", reject); });
        socket = secure;
        buffer = "";
        attach(socket);
        send("EHLO witness.local");
        hello = await reply(250, "hello after TLS");
      } else if (!isLocal(host)) {
        // Never send a password or a sign-in link in the clear across a network.
        throw new Error("The mail server does not offer TLS. Use smtps:// or a server with STARTTLS.");
      }
    }
    if (u.username) {
      const user = decodeURIComponent(u.username);
      const pass = decodeURIComponent(u.password);
      send("AUTH PLAIN " + Buffer.from(`\u0000${user}\u0000${pass}`).toString("base64"));
      await reply(235, "signing in");
    }
    send(`MAIL FROM:<${from}>`);
    await reply(250, "sender");
    send(`RCPT TO:<${to}>`);
    await reply(250, "recipient");
    send("DATA");
    await reply(354, "message");
    const headers = [
      `From: ${oneLine(cfg.from)}`,
      `To: <${to}>`,
      `Subject: ${oneLine(msg.subject)}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${nodeCrypto.randomBytes(16).toString("hex")}@${from.split("@")[1]}>`,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: 8bit",
    ];
    // Lines are CRLF; a line that starts with a dot is doubled so it is not read as the end.
    const body = msg.text.replace(/\r?\n/g, "\r\n").replace(/^\./gm, "..");
    socket.write(headers.join("\r\n") + "\r\n\r\n" + body + "\r\n.\r\n");
    await reply(250, "sending");
    send("QUIT");
    await reply(221, "goodbye").catch(() => { /* the message is already accepted */ });
  } finally {
    socket.destroy();
  }
}
