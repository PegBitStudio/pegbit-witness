// Turns CHANGELOG.md into the small public release list that Witness servers read
// (https://witness.pegbitstudio.com/releases.json) to show "a newer version is available".
// It holds versions, dates and plain-English notes only. No image digests: the update script
// pins the digest itself and checks PegBit's signature, so this list is never trusted to say what to run.

/** Plain text from one changelog bullet: no bold, no code marks, no links, and short. */
export function plain(text, max = 220) {
  const t = String(text)
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
  if (t.length <= max) return t;
  const cut = t.slice(0, max);
  const end = Math.max(cut.lastIndexOf(". "), cut.lastIndexOf("; "));
  return (end > 60 ? cut.slice(0, end + 1) : cut.replace(/\s+\S*$/, "") + "…").trim();
}

/** First sentence or two of a bullet: the headline. */
function headline(text) {
  const t = plain(text, 400);
  const m = /^(.{40,}?[.!?])(\s|$)/.exec(t);
  return plain(m ? m[1] : t, 200);
}

export function buildReleaseFeed(changelog) {
  const releases = [];
  const sections = String(changelog).split(/^## /m).slice(1);
  for (const section of sections) {
    const head = /^\[([^\]]+)\](?:\s*-\s*(\d{4}-\d{2}-\d{2}))?/.exec(section);
    if (!head || head[1].toLowerCase() === "unreleased") continue;
    const version = head[1];
    if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) continue;
    const body = section.slice(section.indexOf("\n") + 1);
    const upgrade = /^\*\*(Upgrading from[^*]*)\*\*\s*(.+)$/m.exec(body);
    const notes = [];
    let inList = false;
    for (const line of body.split("\n")) {
      if (/^### /.test(line)) { inList = true; continue; }
      if (inList && /^- /.test(line)) notes.push(headline(line.slice(2)));
    }
    releases.push({
      version,
      ...(head[2] ? { date: head[2] } : {}),
      ...(upgrade ? { upgrade: plain(`${upgrade[1]} ${upgrade[2]}`, 400) } : {}),
      notes: notes.filter(Boolean).slice(0, 10),
    });
  }
  return { generated: "from CHANGELOG.md", releases };
}
