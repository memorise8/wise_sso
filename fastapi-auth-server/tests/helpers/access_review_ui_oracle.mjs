import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.dataset = {};
    this.events = {};
    this.disabled = false;
    this.hidden = false;
    this.value = "";
    this._text = "";
  }
  set textContent(value) {
    this.children = [];
    this._text = String(value);
  }
  get textContent() {
    return this._text + this.children.map((child) => child.textContent).join("");
  }
  set innerHTML(value) {
    throw new Error("금지된 HTML 삽입이 실행됐습니다.");
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this._text = "";
    this.children = [...nodes];
  }
  addEventListener(name, callback) {
    (this.events[name] ??= []).push(callback);
  }
  fire(name) {
    for (const callback of this.events[name] ?? []) callback({ preventDefault() {} });
  }
  remove() {
    this.removed = true;
  }
  reset() {}
  querySelector(selector) {
    return nodes.get(selector) ?? null;
  }
  querySelectorAll() {
    return walk(this).filter((node) =>
      ["BUTTON", "INPUT", "SELECT"].includes(node.tagName));
  }
  createTHead() {
    const head = new Element("thead");
    this.append(head);
    return head;
  }
  createTBody() {
    const body = new Element("tbody");
    this.append(body);
    return body;
  }
  insertRow() {
    const row = new Element("tr");
    this.append(row);
    return row;
  }
}
function walk(node) {
  return [node, ...node.children.flatMap(walk)];
}
async function settle() {
  for (let index = 0; index < 40; index += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

const mode = process.argv[3];
const viewer = mode === "viewer";
const nodes = new Map();
for (const [name, tag] of [
  ["panel", "section"], ["start", "form"], ["status", "p"],
  ["list", "ul"], ["list-pager", "div"], ["detail", "section"],
  ["title", "h3"], ["metadata", "p"], ["counts", "p"],
  ["filter", "select"], ["items", "div"], ["item-pager", "div"],
  ["complete", "button"], ["refresh", "button"],
  ["keep-pending", "button"], ["services", "fieldset"],
]) {
  nodes.set(`[data-review-${name}]`, new Element(tag));
}
const panel = nodes.get("[data-review-panel]");
const nav = new Element("button");
const form = nodes.get("[data-review-start]");
const complete = nodes.get("[data-review-complete]");
const filter = nodes.get("[data-review-filter]");
panel.append(...[...nodes.values()].filter((node) => node !== panel));
filter.value = "";
complete.dataset.reviewBlocked = "true";
const keepPending = nodes.get("[data-review-keep-pending]");
keepPending.dataset.reviewBlocked = "true";
const services = nodes.get("[data-review-services]");

const malicious = '<img src=x onerror="globalThis.reviewXss=1">';
form.values = {
  title: malicious, reasonCode: "정기 점검",
};
form.fields = Object.entries(form.values).map(([name, value]) => {
  const field = new Element("input");
  field.name = name;
  field.value = value;
  form.append(field);
  return field;
});

const review = {
  id: "review-id", title: malicious, status: "OPEN",
  startedById: "admin-id", startedByEmail: "admin@example.invalid", startedAt: "2026-11-17T00:00:00+00:00",
  total: 1, counts: { PENDING: 1, KEEP: 0, REVOKE: 0, ALREADY_REMOVED: 0 },
};
const pendingItem = {
  id: "item-2", userId: "target-2", userName: "second", userEmail: "second@example.invalid",
  userType: "EMPLOYEE", userStatus: "ACTIVE", serviceKey: "sso", roleName: "viewer",
  decision: "PENDING", decidedById: null, decidedAt: null, reasonCode: null,
};
const item = {
  id: "item-id", userId: "target-id", userName: malicious,
  userEmail: "synthetic@example.invalid", userType: "EMPLOYEE",
  userStatus: "ACTIVE", serviceKey: "gitlab", roleName: "user",
  decision: "PENDING", decidedById: null, decidedAt: null, reasonCode: null,
};
const calls = [];
let confirmations = 0;
let prompts = 0;
const document = {
  createElement: (tag) => new Element(tag),
  querySelector(selector) {
    if (selector === '[data-nav="reviews"]') return nav;
    if (selector === 'meta[name="admin-access"]') {
      return { content: viewer ? "viewer" : "admin" };
    }
    if (selector === 'meta[name="admin-session-csrf"]') return { content: "synthetic-csrf" };
    return nodes.get(selector) ?? null;
  },
};

const context = vm.createContext({
  document, Intl, Date, Error, URLSearchParams,
  FormData: class {
    constructor(target) {
      this.values = Object.fromEntries(
        target.fields.filter((field) => !field.disabled)
          .map((field) => [field.name, field.value])
      );
    }
    get(key) { return this.values[key] ?? ""; }
  },
  location: { hash: "", assign() {} },
  window: {
    prompt: () => { prompts += 1; return "점검 확인"; },
    confirm: () => { confirmations += 1; return true; },
  },
  fetch: async (path, options) => {
    const url = new URL(path, "https://example.invalid");
    if (url.pathname === "/oauth2/admin/api/roles") {
      calls.push({ suffix: "roles", method: "GET" });
      const items = url.searchParams.get("page") === "1" ? [
        { id: "r1", serviceKey: "sso", name: "admin" },
        { id: "r2", serviceKey: "gitlab", name: "user" },
        { id: "r3", serviceKey: malicious, name: "user" },
      ] : [];
      return { ok: true, status: 200, json: async () => ({ items, total: 3, page: 1, pageSize: 100 }) };
    }
    const suffix = url.pathname.replace("/oauth2/admin/api/access-reviews", "");
    const method = options.method ?? "GET";
    const body = options.body ? JSON.parse(options.body) : null;
    calls.push({ suffix, method, body, headers: options.headers });
    let payload;
    if (suffix === "" && method === "POST") {
      payload = review;
    } else if (suffix === "") {
      payload = { items: [review], page: 1, pageSize: 25, hasMore: false };
    } else if (suffix === "/review-id/items") {
      const selected = url.searchParams.get("decision");
      const all = mode === "keep-pending" ? [item, pendingItem] : [item];
      payload = {
        items: all.filter((entry) => !selected || selected === entry.decision),
        page: 1, pageSize: 25, hasMore: false,
      };
    } else if (suffix.endsWith("/decision")) {
      item.decision = mode === "conflict" ? "KEEP" : body.decision;
      item.decidedById = "admin-id";
      item.decidedByEmail = "admin@example.invalid";
      item.decidedAt = "2026-11-17T00:01:00+00:00";
      item.reasonCode = body.reasonCode ?? "권한 유지(변경 없음)";
      review.counts.PENDING = 0;
      review.counts[item.decision] = 1;
      if (mode === "conflict") {
        return {
          ok: false, status: 409,
          json: async () => ({ error: { code: "ACCESS_REVIEW_ITEM_DECIDED" } }),
        };
      }
      payload = { decision: item.decision };
    } else if (suffix.endsWith("/keep-pending")) {
      for (const entry of [item, pendingItem]) {
        if (entry.decision === "PENDING") {
          entry.decision = "KEEP";
          review.counts.PENDING -= 1;
          review.counts.KEEP += 1;
        }
      }
      payload = { kept: 1, alreadyRemoved: 0 };
    } else if (suffix.endsWith("/complete")) {
      review.status = "COMPLETED";
      review.completedById = mode === "different-completer" ? "other-admin-id" : "admin-id";
      review.completedByEmail = mode === "different-completer"
        ? "other@example.invalid" : "admin@example.invalid";
      review.completedAt = "2026-11-17T00:02:00+00:00";
      payload = review;
    } else {
      payload = review;
    }
    return { ok: true, status: method === "POST" && suffix === "" ? 201 : 200, json: async () => payload };
  },
});

new vm.Script(fs.readFileSync(process.argv[2], "utf8")).runInContext(context);

if (viewer) {
  assert.equal(panel.removed, true);
  assert.equal(nav.removed, true);
  assert.equal(calls.length, 0);
} else {
  if (mode === "keep-pending") {
    review.total = 2;
    review.counts.PENDING = 2;
  }
  form.fire("submit");
  await settle();
  assert.ok(!calls.some((call) => call.method === "POST"));
  assert.match(nodes.get("[data-review-status]").textContent, /서비스를 하나 이상/);

  nav.fire("click");
  await settle();
  const boxes = walk(services).filter((node) => node.tagName === "INPUT");
  assert.deepEqual(boxes.map((box) => box.value), ["<img src=x onerror=\"globalThis.reviewXss=1\">", "gitlab", "sso"].sort());
  for (const box of boxes) box.checked = box.value === "sso" || box.value === "gitlab";
  form.fire("submit");
  await settle();
  const start = calls.find((call) => call.method === "POST" && call.suffix === "");
  assert.deepEqual(start.body.serviceKeys, ["gitlab", "sso"]);
  assert.equal(start.body.title, malicious);
  assert.equal(start.body.reasonCode, "정기 점검");
  assert.equal(start.headers["x-admin-csrf"], "synthetic-csrf");

  assert.equal(filter.value, "");
  const metadata = nodes.get("[data-review-metadata]").textContent;
  assert.match(metadata, /2026-11-17 09:00:00 \(KST\)/);
  assert.match(metadata, /\(KST\)/);
  assert.ok(metadata.includes("admin@example.invalid"));
  assert.ok(!metadata.includes("admin-id"));
  assert.equal(complete.disabled, true);

  if (mode === "keep-pending") {
    assert.equal(keepPending.disabled, false);
    keepPending.fire("click");
    await settle();
    const bulk = calls.filter((call) => call.suffix.endsWith("/keep-pending"));
    assert.equal(bulk.length, 1);
    assert.equal(bulk[0].method, "POST");
    assert.deepEqual(bulk[0].body, {});
    assert.equal(bulk[0].headers["x-admin-csrf"], "synthetic-csrf");
    assert.equal(confirmations, 1);
    assert.match(nodes.get("[data-review-status]").textContent, /유지 1건/);
    assert.equal(keepPending.disabled, true);
    assert.equal(complete.disabled, false);
    process.stdout.write(JSON.stringify({ mode, passed: true }));
    process.exit(0);
  }
  assert.equal(keepPending.disabled, false);
  const label = mode === "KEEP" ? "유지" : "회수";
  const action = walk(nodes.get("[data-review-items]")).find(
    (node) => node.tagName === "BUTTON" && node.textContent === label
  );
  assert.ok(action);
  action.fire("click");
  await settle();

  const decisions = calls.filter((call) => call.suffix.endsWith("/decision"));
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].body.reasonCode, mode === "KEEP" ? undefined : "점검 확인");
  assert.equal(prompts, mode === "KEEP" ? 0 : 1);
  assert.equal(decisions[0].headers["x-admin-csrf"], "synthetic-csrf");
  assert.equal(confirmations, mode === "KEEP" ? 0 : 1);
  assert.equal(complete.disabled, false);

  if (mode === "conflict") {
    assert.match(nodes.get("[data-review-status]").textContent, /이미 결정/);
  } else {
    assert.equal(item.decision, mode === "KEEP" ? "KEEP" : "REVOKE");
    complete.fire("click");
    await settle();
    assert.equal(review.status, "COMPLETED");
    const completedMetadata = nodes.get("[data-review-metadata]").textContent;
    assert.equal(completedMetadata.split("admin@example.invalid").length - 1, 1);
    if (mode === "different-completer") {
      assert.ok(completedMetadata.includes("other@example.invalid"));
    }
    assert.equal(complete.disabled, true);
    assert.equal(calls.filter((call) => call.suffix.endsWith("/complete")).length, 1);
  }

  assert.ok(walk(panel).some((node) => node.textContent.includes(malicious)));
  assert.ok(!walk(panel).some((node) =>
    ["IMG", "SCRIPT", "SVG", "IFRAME"].includes(node.tagName)));
  assert.equal(context.reviewXss, undefined);
}
process.stdout.write(JSON.stringify({ mode, passed: true }));
