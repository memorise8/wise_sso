const tokenStorageKey = "wise_sso_admin_access_token";
const userStatuses = ["ACTIVE", "PENDING_EMAIL_VERIFICATION", "SUSPENDED", "DELETED"];
const statusLabels = { ACTIVE: "활성", PENDING_EMAIL_VERIFICATION: "인증 대기", SUSPENDED: "정지", DELETED: "삭제" };
const serviceLabels = { "gitlab-temis": "GitLab", "agent-hub-dash": "에이전트 허브", "fantra-oidc": "Fantra" };

const tokenForm = document.querySelector("[data-token-form]");
const filterForm = document.querySelector("[data-filter-form]");
const userTable = document.querySelector("[data-users]");
const summary = document.querySelector("[data-summary]");
const notice = document.querySelector("[data-notice]");
const health = document.querySelector("[data-health]");
const auditList = document.querySelector("[data-audit]");
const adminApiBase = document.querySelector("meta[name='admin-api-base']")?.getAttribute("content") ?? "/admin";

const sessionAuth = document.querySelector("meta[name='admin-auth-mode']")?.getAttribute("content") === "session";
const readOnly = document.querySelector("meta[name='admin-access']")?.getAttribute("content") === "viewer";
if (readOnly) {
  for (const control of document.querySelectorAll(
    "[data-bulk-type-form], [data-select-all], [data-audit-export], [data-admin-operations], [data-view='security']"
  )) control.remove();
}
const adminCsrf = document.querySelector("meta[name='admin-session-csrf']")?.getAttribute("content") ?? "";
if (sessionAuth) window.sessionStorage.removeItem(tokenStorageKey);

const bulkForm = document.querySelector("[data-bulk-type-form]");
const bulkType = document.querySelector("[data-bulk-type]");
const bulkSubmit = document.querySelector("[data-bulk-submit]");
const selectedCount = document.querySelector("[data-selected-count]");
const selectAll = document.querySelector("[data-select-all]");
const selectedUserIds = new Set();
let visibleUserIds = new Set();
let adminBusy = false;

// Token mode (legacy /manage-api) has no role catalogue endpoint; keep its two original grants.
let roleCatalogue = [
  { serviceKey: "fantra", name: "user", externalAllowed: false },
  { serviceKey: "sso", name: "admin", externalAllowed: false }
];

const syncSelection = () => {
  if (selectedCount) selectedCount.textContent = `선택 ${selectedUserIds.size}명`;
  if (selectAll instanceof HTMLInputElement) {
    selectAll.checked = visibleUserIds.size > 0 && selectedUserIds.size === visibleUserIds.size;
    selectAll.indeterminate = selectedUserIds.size > 0 && selectedUserIds.size < visibleUserIds.size;
    selectAll.disabled = adminBusy || visibleUserIds.size === 0;
  }
  if (bulkSubmit instanceof HTMLButtonElement) {
    bulkSubmit.disabled = adminBusy || selectedUserIds.size === 0;
  }
  for (const input of userTable?.querySelectorAll("input[data-select-user]") ?? []) {
    if (input instanceof HTMLInputElement) input.checked = selectedUserIds.has(input.dataset.selectUser);
  }
};

const clearSelection = () => {
  selectedUserIds.clear();
  syncSelection();
};

const tokenInput = tokenForm?.querySelector("input[name='token']");

const setNotice = (tone, message) => {
  if (!(notice instanceof HTMLElement)) {
    return;
  }
  notice.hidden = false;
  notice.dataset.tone = tone;
  notice.textContent = message;
  window.setTimeout(() => {
    notice.hidden = true;
  }, 4200);
};

// Server error codes shown to administrators in Korean; other codes keep the server message.
const adminErrorMessages = {
  EMPLOYEE_REQUIRED: "직원으로 분류된 사용자만 받을 수 있는 권한입니다. 먼저 사용자 유형을 '직원'으로 바꾸세요.",
  EXTERNAL_ROLE_NOT_ALLOWED: "외부 계정에는 이 권한을 줄 수 없습니다 (외부 계정은 gitlab:user만 가능).",
  EXTERNAL_ACCOUNT_MANAGED: "외부 계정의 유형은 바꿀 수 없습니다. 기한·정지는 '외부 계정' 패널에서 관리하세요.",
  NOT_EXTERNAL_ACCOUNT: "외부 계정에서만 할 수 있는 작업입니다.",
  LEGACY_ADMIN_ROLE_DISABLED: "temis:admin은 더 이상 줄 수 없습니다. 관리자는 sso:admin을 쓰세요.",
  LAST_SSO_ADMIN: "마지막 SSO 관리자의 권한은 뺄 수 없습니다. 다른 관리자를 먼저 지정하세요.",
  USER_CHANGED: "그사이 사용자 정보가 바뀌었습니다. 새로고침 후 다시 시도하세요.",
  INVALID_USER_TYPE: "지원하지 않는 사용자 유형입니다.",
  INVALID_USER_STATUS: "지원하지 않는 상태입니다.",
  INVALID_ROLE: "역할 형식이 올바르지 않습니다.",
  INVALID_ACCOUNT_TERM: "기한은 1~365일 사이 정수로 입력하세요.",
  FORBIDDEN: "이 작업을 할 권한이 없습니다. 자기 자신의 관리자 권한·세션·상태는 바꿀 수 없습니다."
};

const authToken = () => sessionAuth ? "" : window.sessionStorage.getItem(tokenStorageKey) ?? "";

const setBusy = (busy) => {
  adminBusy = busy;
  for (const control of document.querySelectorAll("button, input, select")) {
    if (control instanceof HTMLButtonElement || control instanceof HTMLInputElement || control instanceof HTMLSelectElement) {
      control.disabled = busy || control.dataset.typeChangeBlocked === "true";
    }
  }
  syncSelection();
};

const apiPath = (path) => `${adminApiBase}${path}`;

const apiFetch = async (path, options = {}) => {
  if (readOnly && !["GET", "HEAD"].includes((options.method ?? "GET").toUpperCase())) {
    throw new Error("읽기 전용 계정으로는 변경할 수 없습니다.");
  }
  const token = authToken();
  if (!sessionAuth && !token) {
    throw new Error("관리자 Access Token을 먼저 저장하세요.");
  }

  const response = await fetch(apiPath(path), {
    ...options,
    credentials: "same-origin",
    headers: {
      ...(sessionAuth ? {} : { authorization: `Bearer ${token}` }),
      "content-type": "application/json",
      ...(options.headers ?? {}),
      ...(sessionAuth && !["GET", "HEAD"].includes((options.method ?? "GET").toUpperCase()) ? { "x-admin-csrf": adminCsrf } : {})
    }
  });
  const text = await response.text();
  const payload = text ? JSON.parse(text) : null;
  if (!response.ok) {
    if (sessionAuth && response.status === 401) {
      window.location.assign("/oauth2/admin/login?reauth=1");
      throw new Error("관리자 로그인이 만료됐습니다. 다시 로그인하세요.");
    }
    const code = payload?.error?.code;
    throw new Error(adminErrorMessages[code] ?? payload?.error?.message ?? "요청을 처리하지 못했습니다.");
  }
  return payload;
};

const formatDate = (value) => new Intl.DateTimeFormat("ko-KR", {
  timeZone: "Asia/Seoul",
  dateStyle: "medium",
  timeStyle: "short"
}).format(new Date(value));

const formatDay = (value) => new Intl.DateTimeFormat("ko-KR", { timeZone: "Asia/Seoul", dateStyle: "medium" }).format(new Date(value));

// Every change asks why; the answer is stored as the audit reason.
const askReason = () => window.prompt("변경 사유를 입력하세요. (감사 기록에 남습니다)")?.trim();

let userPage = 1;
let auditPage = 1;

const renderPager = (selector, result, onPage) => {
  const pager = document.querySelector(selector);
  if (!pager) return;
  pager.replaceChildren();
  if (!result || result.total <= result.pageSize) return;
  const last = Math.ceil(result.total / result.pageSize);
  const step = (text, page) => {
    const button = element("button", { className: "secondary-button", text });
    button.type = "button";
    button.addEventListener("click", () => {
      if (!adminBusy) onPage(page);
    });
    return button;
  };
  if (result.page > 1) pager.append(step("이전", result.page - 1));
  pager.append(element("span", { text: `${result.page} / ${last}` }));
  if (result.page < last) pager.append(step("다음", result.page + 1));
};

const roleLabel = (role) => `${role.serviceKey}:${role.name}`;

const element = (tagName, { className, text } = {}) => {
  const node = document.createElement(tagName);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = String(text);
  }
  return node;
};

const renderEmptyUsers = (message) => {
  visibleUserIds = new Set();
  clearSelection();
  if (userTable) {
    const row = element("tr");
    const cell = element("td", { className: "empty-cell", text: message });
    cell.colSpan = 8;
    row.append(cell);
    userTable.replaceChildren(row);
  }
};

const userQueryString = () => {
  if (!(filterForm instanceof HTMLFormElement)) {
    return "";
  }
  const values = new FormData(filterForm);
  const params = new URLSearchParams({ page: String(userPage), pageSize: "50" });
  for (const name of ["email", "status", "role", "userType"]) {
    const value = values.get(name);
    if (typeof value === "string" && value.trim()) {
      params.set(name, value.trim());
    }
  }
  return params.toString();
};

const setSummary = (message) => {
  if (summary) {
    summary.textContent = message;
  }
};

const statusSelect = (user) => {
  const label = element("label", { className: "compact-label" });
  label.append(element("span", { className: "sr-only", text: "상태 변경" }));
  const select = element("select");
  select.dataset.statusSelect = String(user.id);
  for (const status of userStatuses) {
    const option = element("option", { text: statusLabels[status] ?? status });
    option.value = status;
    option.selected = status === user.status;
    select.append(option);
  }
  label.append(select);
  return label;
};

const userTypeSelect = (user) => {
  if (readOnly) {
    const labels = { EMPLOYEE: "직원", CUSTOMER: "고객", EXTERNAL: "외부" };
    return element("span", { text: labels[user.userType] ?? "미분류" });
  }
  if (user.userType === "EXTERNAL") {
    return element("span", { text: "외부" });
  }
  const select = element("select");
  select.dataset.userTypeSelect = String(user.id);
  select.setAttribute("aria-label", "사용자 유형 변경");
  for (const [value, text] of [["UNCLASSIFIED", "미분류"], ["EMPLOYEE", "직원"], ["CUSTOMER", "고객"]]) {
    const option = element("option", { text });
    option.value = value;
    option.selected = value === (user.userType ?? "UNCLASSIFIED");
    select.append(option);
  }
  return select;
};

const typeCellContent = (user) => {
  if (user.userType !== "EXTERNAL") return userTypeSelect(user);
  const tag = element("span", { className: "type-tag", text: "외부" });
  tag.title = "기한·정지는 '외부 계정' 메뉴에서 관리합니다.";
  return tag;
};

const roleAssign = (user) => {
  const wrap = element("div", { className: "role-assign" });
  const select = element("select");
  select.dataset.roleSelect = String(user.id);
  select.setAttribute("aria-label", "부여할 역할");
  const held = new Set(user.roles.map(roleLabel));
  const assignable = roleCatalogue.filter((role) =>
    (user.userType !== "EXTERNAL" || role.externalAllowed) && !held.has(roleLabel(role)));
  for (const role of assignable) {
    const option = element("option", { text: roleLabel(role) });
    option.value = roleLabel(role);
    select.append(option);
  }
  const button = actionButton("secondary-button", "역할 부여", "assignRole", user.id);
  if (!assignable.length) {
    select.append(element("option", { text: "부여할 역할 없음" }));
    select.disabled = true;
    button.disabled = true;
  }
  wrap.append(select, button);
  return wrap;
};

const actionButton = (className, text, datasetName, datasetValue) => {
  const button = element("button", { className, text });
  button.type = "button";
  button.dataset[datasetName] = String(datasetValue);
  return button;
};

const renderUsers = (page) => {
  if (!userTable) {
    return;
  }
  if (!page.items.length) {
    renderEmptyUsers("조회 결과가 없습니다.");
    setSummary("0명");
    return;
  }

  visibleUserIds = new Set(
    page.items.filter((user) => user.userType !== "EXTERNAL").map((user) => String(user.id))
  );
  selectedUserIds.clear();
  const rows = page.items.map((user) => {
    const row = element("tr");
    const selectionCell = element("td");
    const checkbox = element("input");
    checkbox.type = "checkbox";
    checkbox.dataset.selectUser = String(user.id);
    if (user.userType === "EXTERNAL") {
      checkbox.dataset.typeChangeBlocked = "true";
      checkbox.disabled = true;
      checkbox.title = "외부 계정은 유형을 변경할 수 없습니다.";
    }
    checkbox.setAttribute("aria-label", `${user.email ?? user.id} 선택`);
    if (!readOnly) selectionCell.append(checkbox);

    const identityCell = element("td");
    const identity = element("div", { className: "user-main" });
    identity.append(
      (() => {
        const name = element(sessionAuth ? "a" : "span", { className: "user-name", text: user.name ?? "이름 없음" });
        if (sessionAuth) name.href = `/oauth2/admin/users/${encodeURIComponent(user.id)}`;
        return name;
      })(),
      element("span", { className: "user-email", text: user.email ?? "(email 없음)" }),
      element("span", { className: "user-id", text: user.id })
    );
    const avatar = element("span", { className: "avatar", text: (user.name ?? user.email ?? "?").trim().charAt(0).toUpperCase() || "?" });
    avatar.setAttribute("aria-hidden", "true");
    const who = element("div", { className: "user-cell" });
    who.append(avatar, identity);
    identityCell.append(who);

    const statusCell = element("td");
    const status = element("span", { className: "badge", text: statusLabels[user.status] ?? user.status });
    status.dataset.status = String(user.status);
    statusCell.append(status);

    const roleCell = element("td");
    const roles = element("div", { className: "role-list" });
    if (user.roles.length) {
      for (const role of user.roles) {
        if (readOnly) {
          roles.append(element("span", { className: "role-chip", text: roleLabel(role) }));
          continue;
        }
        const button = actionButton("role-chip", `${roleLabel(role)} ×`, "removeRole", user.id);
        button.dataset.roleId = String(role.id);
        button.title = "누르면 이 역할을 뺍니다";
        button.setAttribute("aria-label", `${roleLabel(role)} 역할 빼기`);
        roles.append(button);
      }
    } else {
      roles.append(element("span", { className: "muted", text: "역할 없음" }));
    }
    roleCell.append(roles);

    const accessCell = element("td");
    accessCell.dataset.accessFor = String(user.id);
    accessCell.append(element("span", { className: "type-fixed", text: sessionAuth ? "확인 중…" : "-" }));

    const createdCell = element("td", { className: "nowrap muted", text: formatDay(user.createdAt) });
    const actionCell = element("td", { className: "col-menu" });
    const menu = element("details", { className: "row-menu" });
    const trigger = element("summary", { text: "⋯" });
    trigger.setAttribute("aria-label", `${user.email ?? user.id} 관리`);
    const actions = element("div", { className: "action-list" });
    actions.append(
      element("span", { className: "menu-label", text: "상태" }),
      statusSelect(user),
      element("span", { className: "menu-label", text: "역할 주기" }),
      roleAssign(user),
      actionButton("danger-button", "로그인 세션 끊기", "revoke", user.id)
    );
    menu.append(trigger, actions);
    if (!readOnly) actionCell.append(menu);

    const typeCell = element("td");
    typeCell.append(typeCellContent(user));
    row.append(selectionCell, identityCell, statusCell, typeCell, roleCell, accessCell, createdCell, actionCell);
    return row;
  });
  userTable.replaceChildren(...rows);
  syncSelection();
  void loadServiceAccess(page.items);
  setSummary(`총 ${page.total}명 중 ${page.items.length}명 표시`);
};

const loadUsers = async () => {
  if (adminBusy) return;
  const query = userQueryString();
  setBusy(true);
  try {
    let page = await apiFetch(`/users?${query}`);
    const last = Math.max(1, Math.ceil(page.total / page.pageSize));
    if (userPage > last) {
      userPage = last;
      const corrected = new URLSearchParams(query);
      corrected.set("page", String(last));
      page = await apiFetch(`/users?${corrected}`);
    }
    renderUsers(page);
    renderPager("[data-user-pager]", page, (next) => {
      userPage = next;
      void loadUsers();
    });
  } catch (error) {
    renderPager("[data-user-pager]", null);
    renderEmptyUsers(error instanceof Error ? error.message : "조회 실패");
    setNotice("error", error instanceof Error ? error.message : "조회 실패");
  } finally {
    setBusy(false);
  }
};

const patchStatus = async (userId, status, reasonCode) => {
  await apiFetch(`/users/${encodeURIComponent(userId)}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status, reasonCode })
  });
};

const addRole = async (userId, serviceKey, name, reasonCode) => {
  await apiFetch(`/users/${encodeURIComponent(userId)}/roles`, {
    method: "POST",
    body: JSON.stringify({ serviceKey, name, reasonCode })
  });
};

const accessReasons = {
  OIDC_USER_INACTIVE: "정지·삭제됐거나 이메일 인증 전",
  OIDC_ACCOUNT_EXPIRED: "외부 계정 기한 지남",
  OIDC_EMAIL_UNVERIFIED: "이메일 인증 전",
  OIDC_USER_TYPE_DENIED: "이 서비스가 받지 않는 사용자 유형",
  OIDC_REQUIRED_ROLE_MISSING: "필요한 역할 없음",
  OIDC_GROUPS_INVALID: "역할 구성 오류",
  OIDC_INVITATION_REQUIRED: "역할 없음 (서비스에서 초대받아야 입장)"
};

// Fantra·TEMIS and the SSO admin portal are not OIDC clients; their access follows the role alone.
// temis is the legacy name of the fantra service key; either one grants Fantra access.
const roleServices = [
  [["fantra", "temis"], "user", "Fantra·TEMIS"],
  [["sso"], "admin", "SSO 관리자"]
];

const renderAccess = (cell, entries, user) => {
  const active = user?.status === "ACTIVE";
  const named = entries.map((entry) => ({
    service: serviceLabels[entry.clientId] ?? entry.clientId,
    allowed: entry.allowed,
    reason: entry.allowed ? "로그인 가능" : accessReasons[entry.reason] ?? entry.reason
  }));
  for (const [serviceKeys, name, service] of roleServices) {
    const held = user?.roles.some((role) => serviceKeys.includes(role.serviceKey) && role.name === name);
    named.push({ service, allowed: Boolean(active && held), reason: held ? (active ? "로그인 가능" : "계정 비활성") : `${serviceKeys[0]}:${name} 없음` });
  }
  const allowed = named.filter((entry) => entry.allowed);
  const denied = named.filter((entry) => !entry.allowed);
  const list = element("div", { className: "access-list" });
  if (!allowed.length) list.append(element("span", { className: "access-none", text: "사용 가능한 서비스 없음" }));
  for (const entry of allowed) {
    const chip = element("span", { className: "access-chip", text: entry.service });
    chip.title = entry.reason;
    list.append(chip);
  }
  cell.replaceChildren(list);
  if (denied.length) {
    const detail = element("details", { className: "access-denied" });
    detail.append(element("summary", { text: `불가 ${denied.length}개` }));
    for (const entry of denied) detail.append(element("p", { text: `${entry.service}: ${entry.reason}` }));
    cell.append(detail);
  }
};

const loadServiceAccess = async (users) => {
  if (!sessionAuth || !users.length || !userTable) return;
  try {
    const params = new URLSearchParams(users.map((user) => ["id", String(user.id)]));
    const data = await apiFetch(`/service-access?${params.toString()}`);
    const byId = new Map(users.map((user) => [String(user.id), user]));
    for (const cell of userTable.querySelectorAll("td[data-access-for]")) {
      const entries = data.users[cell.dataset.accessFor];
      if (entries) renderAccess(cell, entries, byId.get(cell.dataset.accessFor));
    }
  } catch {
    for (const cell of userTable.querySelectorAll("td[data-access-for]")) {
      cell.replaceChildren(element("span", { className: "type-fixed", text: "확인 실패" }));
    }
  }
};

const loadRoles = async () => {
  if (!sessionAuth) return;
  try {
    const roles = [];
    for (let page = 1; ; page += 1) {
      const result = await apiFetch(`/roles?page=${page}&pageSize=100`);
      roles.push(...result.items);
      if (roles.length >= result.total || !result.items.length) break;
    }
    roleCatalogue = roles;
  } catch {
    // Keep the built-in grants when the catalogue is unavailable.
  }
};

const removeRole = async (userId, roleId, reasonCode) => {
  await apiFetch(`/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}`, {
    method: "DELETE",
    body: JSON.stringify({ reasonCode })
  });
};

const revokeSessions = async (userId, reasonCode) => {
  await apiFetch(`/users/${encodeURIComponent(userId)}/revoke-sessions`, {
    method: "POST",
    body: JSON.stringify({ reasonCode })
  });
};

const runUserAction = async (task, successMessage) => {
  setBusy(true);
  try {
    await task();
    setNotice("success", successMessage);
  } catch (error) {
    setNotice("error", error instanceof Error ? error.message : "요청 실패");
    return;
  } finally {
    setBusy(false);
  }
  // loadUsers skips while busy, so refresh only after the controls are released.
  await loadUsers();
  void loadAdminOverview();
};

const auditEventLabels = new Map([
  ["admin_oidc_policy_initialized", "서비스 접근 정책 초기 등록"],
  ["admin_oidc_policy_requested", "서비스 접근 정책 변경 요청"],
  ["admin_oidc_policy_approved", "서비스 접근 정책 변경 승인"],
  ["admin_oidc_policy_rejected", "서비스 접근 정책 변경 거절"],
  ["employee_invitation_created", "직원 초대 생성"],
  ["employee_invitation_resent", "직원 초대 재발송"],
  ["employee_invitation_cancelled", "직원 초대 취소"],
  ["employee_invitation_accepted", "직원 초대 수락"],
  ["employee_invitation_delivery_failed", "직원 초대 전달 실패"],
  ["oidc_authorize", "서비스 로그인 권한 확인"],
  ["admin_user_status_changed", "사용자 상태 변경"],
  ["admin_user_type_changed", "사용자 유형 변경"],
  ["admin_user_role_assigned", "역할 부여"],
  ["admin_user_role_removed", "역할 회수"],
  ["admin_user_sessions_revoked", "사용자 세션 끊기"],
  ["admin_user_unlocked", "사용자 잠금 해제"],
  ["external_account_cleanup_completed", "외부 계정 만료 정리 완료"],
  ["admin_browser_login", "관리자 로그인"],
  ["admin_authorization_failure", "관리자 권한 확인 실패"],
  ["admin_access_review_started", "권한 점검 시작"],
  ["admin_access_review_item_decided", "권한 점검 항목 결정"],
  ["admin_access_review_pending_kept", "권한 점검 미결정 일괄 유지"],
  ["admin_access_review_completed", "권한 점검 완료"],
  ["admin_audit_logs_exported", "감사 로그 CSV 내보내기"],
  ["external_account_extended", "외부 계정 연장"],
  ["external_account_memo_updated", "외부 계정 메모 변경"],
  ["external_account_expired", "외부 계정 만료"],
  ["external_invitation_created", "외부 계정 초대 생성"],
  ["external_invitation_resent", "외부 계정 초대 재발송"],
  ["external_invitation_cancelled", "외부 계정 초대 취소"],
  ["external_invitation_accepted", "외부 계정 초대 수락"],
  ["external_invitation_delivery_failed", "외부 계정 초대 전달 실패"],
  ["login_success", "로그인 성공"],
  ["login_failure", "로그인 실패"],
  ["lockout", "계정 잠금"],
  ["oidc_token", "OIDC 토큰 요청"],
]);

let appliedAuditFilters = new URLSearchParams();

const auditQuery = () => {
  const query = new URLSearchParams(appliedAuditFilters);
  query.set("page", String(auditPage));
  query.set("pageSize", "20");
  return query.toString();
};

const renderAudit = (page) => {
  if (!auditList) {
    return;
  }
  if (!page.items.length) {
    auditList.replaceChildren(element("p", { className: "empty-cell", text: "감사 로그가 없습니다." }));
    return;
  }

  const items = page.items.map((item) => {
    const article = element("article", { className: "audit-item" });
    article.append(
      element("strong", { text: (auditEventLabels.get(item.eventType) ?? item.eventType) }),
      element("span", { text: `${item.outcome}${item.reasonCode ? ` / ${item.reasonCode}` : ""}` }),
      element("span", { text: item.userEmail ?? item.targetUserEmail ?? "사용자 정보 없음" }),
      element("time", { text: formatDate(item.createdAt) })
    );
    article.append(
      element("p", { text: `처리한 관리자: ${item.actorUserEmail ?? (item.actorUserId ? "이메일 정보 없음" : "시스템 또는 삭제된 계정")}` }),
      element("p", { text: `대상 사용자: ${item.targetUserEmail ?? item.userEmail ?? "대상 없음 또는 삭제된 계정"}` }),
    );
    return article;
  });
  auditList.replaceChildren(...items);
};

const loadAudit = async () => {
  if (adminBusy) return;
  setBusy(true);
  try {
    let page = await apiFetch(`/audit-logs?${auditQuery()}`);
    const last = Math.max(1, Math.ceil(page.total / page.pageSize));
    if (auditPage > last) {
      auditPage = last;
      page = await apiFetch(`/audit-logs?${auditQuery()}`);
    }
    renderAudit(page);
    renderPager("[data-audit-pager]", page, (next) => {
      auditPage = next;
      void loadAudit();
    });
  } catch (error) {
    renderPager("[data-audit-pager]", null);
    if (auditList) {
      auditList.replaceChildren(element("p", {
        className: "empty-cell",
        text: error instanceof Error ? error.message : "조회 실패"
      }));
    }
    setNotice("error", error instanceof Error ? error.message : "조회 실패");
  } finally {
    setBusy(false);
  }
};

tokenForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!(tokenInput instanceof HTMLInputElement) || !tokenInput.value.trim()) {
    setNotice("error", "Access Token을 입력하세요.");
    return;
  }
  clearSelection();
  window.sessionStorage.setItem(tokenStorageKey, tokenInput.value.trim());
  tokenInput.value = "";
  setNotice("success", "관리자 토큰을 저장했습니다.");
  void loadUsers();
});

document.querySelector("[data-clear-token]")?.addEventListener("click", () => {
  window.sessionStorage.removeItem(tokenStorageKey);
  renderEmptyUsers("토큰을 저장한 뒤 조회하세요.");
  setSummary("토큰을 저장한 뒤 조회하세요.");
  setNotice("success", "관리자 토큰을 삭제했습니다.");
});

filterForm?.addEventListener("input", () => {
  userPage = 1;
  clearSelection();
  renderPager("[data-user-pager]", null);
});

selectAll?.addEventListener("change", () => {
  if (!(selectAll instanceof HTMLInputElement) || adminBusy) return;
  selectedUserIds.clear();
  if (selectAll.checked) for (const userId of visibleUserIds) selectedUserIds.add(userId);
  syncSelection();
});

bulkForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  if (adminBusy || !(bulkType instanceof HTMLSelectElement)) return;
  const ids = Array.from(selectedUserIds);
  const selectedType = bulkType.value;
  if (!ids.length || !["EMPLOYEE", "CUSTOMER", "UNCLASSIFIED"].includes(selectedType)) {
    setNotice("error", "사용자와 변경할 유형을 선택하세요.");
    return;
  }
  const label = { EMPLOYEE: "직원", CUSTOMER: "고객", UNCLASSIFIED: "미분류" }[selectedType];
  if (!window.confirm(`${ids.length}명의 사용자 유형을 ${label}(으)로 변경합니다. 변경된 사용자의 기존 인증 세션이 폐기됩니다. 계속하시겠습니까?`)) return;
  const reasonCode = askReason();
  if (!reasonCode) return;
  setBusy(true);
  void (async () => {
    try {
      const result = await apiFetch("/users/type", {
        method: "PATCH",
        body: JSON.stringify({ userIds: ids, userType: selectedType === "UNCLASSIFIED" ? null : selectedType,
          reasonCode })
      });
      clearSelection();
      setNotice("success", `${result.changedCount}명 변경, ${result.unchangedCount}명은 기존 유형과 같습니다.`);
    } catch (error) {
      setNotice("error", error instanceof Error ? error.message : "일괄 변경 실패");
      return;
    } finally {
      setBusy(false);
    }
    await loadUsers();
  })();
});

filterForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  userPage = 1;
  void loadUsers();
});

document.querySelector("[data-refresh]")?.addEventListener("click", () => {
  void loadUsers();
});

document.querySelector("[data-load-audit]")?.addEventListener("click", () => {
  void loadAudit();
});

userTable?.addEventListener("change", (event) => {
  const target = event.target;
  if (target instanceof HTMLInputElement && target.dataset.selectUser) {
    const id = target.dataset.selectUser;
    if (!adminBusy && visibleUserIds.has(id)) {
      if (target.checked) selectedUserIds.add(id);
      else selectedUserIds.delete(id);
    }
    syncSelection();
    return;
  }
  if (!(target instanceof HTMLSelectElement) || adminBusy) {
    return;
  }
  const typeUserId = target.dataset.userTypeSelect;
  const userId = target.dataset.statusSelect;
  if (!typeUserId && !userId) {
    return;
  }
  const reasonCode = askReason();
  if (!reasonCode) {
    void loadUsers(); // put the select back
    return;
  }
  if (typeUserId) {
    void runUserAction(() => apiFetch(`/users/${encodeURIComponent(typeUserId)}/type`, {
      method: "PATCH",
      body: JSON.stringify({ userType: target.value === "UNCLASSIFIED" ? null : target.value, reasonCode })
    }), "사용자 유형을 변경했습니다.");
    return;
  }
  void runUserAction(() => patchStatus(userId, target.value, reasonCode), "상태를 변경했습니다.");
});

userTable?.addEventListener("click", (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) {
    return;
  }
  const assignTarget = target.dataset.assignRole;
  if (assignTarget) {
    const select = userTable.querySelector(`select[data-role-select='${CSS.escape(assignTarget)}']`);
    const value = select instanceof HTMLSelectElement ? select.value : "";
    const [serviceKey, name] = value.split(":");
    if (!serviceKey || !name) return;
    if (serviceKey === "sso" && !window.confirm(`${value}는 관리자 권한입니다. 부여할까요?`)) return;
    const reasonCode = askReason();
    if (!reasonCode) return;
    void runUserAction(() => addRole(assignTarget, serviceKey, name, reasonCode), `${value} 역할을 부여했습니다.`);
    return;
  }
  const revokeTarget = target.dataset.revoke;
  if (revokeTarget) {
    const reasonCode = askReason();
    if (!reasonCode) return;
    void runUserAction(() => revokeSessions(revokeTarget, reasonCode), "로그인 세션을 끊었습니다.");
    return;
  }
  const removeRoleTarget = target.dataset.removeRole;
  const roleId = target.dataset.roleId;
  if (removeRoleTarget && roleId) {
    const reasonCode = askReason();
    if (!reasonCode) return;
    void runUserAction(() => removeRole(removeRoleTarget, roleId, reasonCode), "역할을 뺐습니다.");
  }
});

void fetch("/healthz")
  .then((response) => {
    if (!health) {
      return;
    }
    health.textContent = response.ok ? "서버 정상" : "서버 확인 필요";
  })
  .catch(() => {
    if (health) {
      health.textContent = "서버 확인 필요";
    }
  });

if (sessionAuth) {
  void loadRoles().then(loadUsers);
} else if (authToken()) {
  void loadUsers();
}

const loadAdminOverview = async () => {
  const panel = document.querySelector("[data-admin-overview]");
  const status = panel?.querySelector("[data-admin-overview-status]");
  const content = panel?.querySelector("[data-admin-overview-content]");
  if (!sessionAuth || !(panel instanceof HTMLElement) || !status || !content) return;

  panel.hidden = false;
  try {
    const data = await apiFetch("/summary");
    const number = new Intl.NumberFormat("ko-KR");
    const types = data.usersByType;
    const total = Object.values(types).reduce((sum, value) => sum + value, 0);
    const expiring = data.externalExpiring;
    const cards = [
      ["전체 사용자", total, `활성 ${number.format(data.usersByStatus.ACTIVE)} · 정지 ${number.format(data.usersByStatus.SUSPENDED)}`],
      ["직원", types.EMPLOYEE, `고객 ${number.format(types.CUSTOMER)} · 미분류 ${number.format(types.UNCLASSIFIED)}`],
      ["외부 계정", types.EXTERNAL, `7일 안 만료 ${number.format(expiring.within7Days)} · 30일 ${number.format(expiring.within30Days)}`, expiring.within7Days > 0],
      ["대기 중인 초대", data.invitations.pending, `링크 만료 ${number.format(data.invitations.expired)}`],
      ["24시간 로그인", data.logins24h.success, `실패 ${number.format(data.logins24h.failure)} · 잠긴 계정 ${number.format(data.lockedAccounts)}`, data.lockedAccounts > 0]
    ];
    const grid = element("dl", { className: "stat-strip" });
    for (const [label, value, detail, warn] of cards) {
      const card = element("div", { className: "stat" });
      if (warn) card.dataset.tone = "warn";
      card.append(
        element("dt", { text: label }),
        element("dd", { text: number.format(value) }),
        element("p", { text: detail })
      );
      grid.append(card);
    }
    const services = Object.entries(data.serviceLoginUsers7d)
      .map(([id, count]) => `${serviceLabels[id] ?? id} ${number.format(count)}명`);
    const line = element("p", {
      className: "stat-foot",
      text: services.length
        ? `최근 7일 서비스별 로그인 사용자 · ${services.join(" · ")}`
        : "최근 7일 서비스 로그인 기록이 없습니다."
    });
    const expiryLinks = element("p", { className: "summary-row" });
    expiryLinks.append(element("span", { text: "만료 예정 외부 계정" }));
    for (const [days, count] of [[7, expiring.within7Days], [30, expiring.within30Days]]) {
      const link = element(readOnly ? "span" : "a", { text: `${days}일 이내 ${number.format(count)}명` });
      if (!readOnly) link.href = `${window.location.pathname}#external-expiry-${days}`;
      expiryLinks.append(link);
    }
    content.replaceChildren(grid, expiryLinks, line);
    status.hidden = true;

    const attention = document.querySelector("[data-attention]");
    const notes = [];
    if (expiring.within7Days > 0) notes.push(`7일 안에 기한이 끝나는 외부 계정 ${expiring.within7Days}개`);
    if (data.lockedAccounts > 0) notes.push(`잠긴 계정 ${data.lockedAccounts}개`);
    if (data.invitations.expired > 0) notes.push(`링크가 만료된 초대 ${data.invitations.expired}건`);
    if (attention instanceof HTMLElement) {
      attention.textContent = notes.length ? `확인이 필요합니다 · ${notes.join(", ")}` : "";
      attention.hidden = notes.length === 0;
    }
  } catch {
    status.textContent = "요약을 불러오지 못했습니다. 페이지를 새로고침해 주세요.";
  }
};

void loadAdminOverview();


const auditEventTypes = document.querySelector("#audit-event-types");
if (auditEventTypes) {
  for (const [code, label] of auditEventLabels) {
    const option = element("option", { text: label });
    option.value = code;
    auditEventTypes.append(option);
  }
}

const auditFilterForm = document.querySelector("[data-audit-filters]");
auditFilterForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  if (adminBusy) return;

  const values = new FormData(auditFilterForm);
  const from = String(values.get("from") ?? "");
  const to = String(values.get("to") ?? "");
  if (from && to && from > to) {
    setNotice("error", "종료일은 시작일 이후여야 합니다.");
    return;
  }

  const filters = new URLSearchParams();
  if (from) filters.set("createdAtFrom", new Date(`${from}T00:00:00+09:00`).toISOString());
  if (to) filters.set("createdAtTo", new Date(`${to}T23:59:59.999+09:00`).toISOString());
  for (const name of ["eventType", "outcome", "actorUserId", "targetUserId"]) {
    const value = String(values.get(name) ?? "").trim();
    if (value) filters.set(name, value);
  }

  appliedAuditFilters = filters;
  auditPage = 1;
  void loadAudit();
});


const auditExportButton = document.querySelector("[data-audit-export]");
if (sessionAuth && !readOnly && auditExportButton) {
  auditExportButton.hidden = false;
  auditExportButton.addEventListener("click", async () => {
    if (adminBusy) return;
    const reasonCode = window.prompt("감사 로그를 내보내는 사유를 입력하세요.")?.trim();
    if (!reasonCode) return;

    const url = "/oauth2/admin/api/audit-logs/export";
    const query = appliedAuditFilters.toString();
    setBusy(true);
    try {
      const response = await fetch(query ? `${url}?${query}` : url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "x-admin-csrf": adminCsrf },
        body: JSON.stringify({ reasonCode }),
      });
      if (!response.ok) throw new Error(`CSV 내보내기 실패 (${response.status})`);
      const objectUrl = URL.createObjectURL(await response.blob());
      const link = element("a");
      link.href = objectUrl;
      link.download = "audit-logs.csv";
      link.click();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      setNotice("success", "감사 로그 CSV 다운로드를 시작했습니다.");
    } catch (error) {
      setNotice("error", error instanceof Error ? error.message : "CSV 내보내기 실패");
    } finally {
      setBusy(false);
    }
  });
}


const initSecurityPanel = () => {
  if (!sessionAuth || readOnly) return;
  const nav = document.querySelector('[data-nav="security"]');
  const panel = document.querySelector('[data-view="security"]');
  if (!nav || !panel) return;

  const view = panel.querySelector("[data-security-view]");
  const help = panel.querySelector("[data-security-help]");
  const status = panel.querySelector("[data-security-status]");
  const rows = panel.querySelector("[data-security-rows]");
  const pager = panel.querySelector("[data-security-pager]");
  const descriptions = {
    "failure-ip": "최근 24시간 기준. 10분 이내 5건 이상 실패한 IP를 강조합니다.",
    "failure-account": "최근 24시간 기준. 10분 이내 5건 이상 실패한 계정을 강조합니다.",
    locked: "현재 비밀번호 로그인이 잠긴 계정입니다.",
    inactive: "정지 후보입니다. 실제 정지는 사용자 상세에서 관리자가 결정합니다.",
  };
  let loadSequence = 0;

  const showError = (error) => {
    status.textContent = error instanceof Error ? error.message : "요청에 실패했습니다.";
  };

  const load = async (page = 1, message = "") => {
    const kind = view.value;
    const sequence = ++loadSequence;
    help.textContent = descriptions[kind];
    status.textContent = "조회 중입니다.";
    rows.replaceChildren();
    pager.replaceChildren();

    try {
      const result = await apiFetch(`/security/${kind}?page=${page}`);
      if (sequence !== loadSequence) return;
      if (!result.items.length && page > 1) {
        await load(page - 1, message);
        return;
      }
      status.textContent = message || (result.items.length ? "" : "표시할 기록이 없습니다.");

      for (const item of result.items) {
        const row = element("li");
        const label = item.ipAddress ?? item.email ?? item.userId;
        if (kind.startsWith("failure-")) {
          if (item.concentrated) {
            row.classList.add("security-failure-highlight");
            row.append(element("strong", {
              className: "security-failure-badge",
              text: "10분 내 5회 이상 실패",
            }));
          }
          row.append(element("span", {
            text: `${label} · ${item.failureCount}건 · 마지막 실패 ${formatDate(item.lastFailedAt)}`,
          }));
        } else {
          const link = element("a", { text: label });
          link.href = `/oauth2/admin/users/${encodeURIComponent(item.userId)}`;
          row.append(link);
          if (kind === "locked") {
            row.append(element("span", {
              text: ` · 실패 ${item.failedLoginCount}회 · 잠금 만료 ${formatDate(item.lockedUntil)} `,
            }));
            const unlock = element("button", { text: "잠금 해제" });
            unlock.type = "button";
            unlock.addEventListener("click", async () => {
              const reason = askReason();
              if (!reason) return;
              if (reason.length > 128) {
                status.textContent = "변경 사유는 128자 이내로 입력하세요.";
                return;
              }
              unlock.disabled = true;
              try {
                const change = await apiFetch(`/users/${encodeURIComponent(item.userId)}/unlock`, {
                  method: "POST",
                  body: JSON.stringify({ reasonCode: reason }),
                });
                if (sequence === loadSequence) {
                  await load(page, change.unlocked ? "잠금을 해제했습니다." : "현재 잠금 상태가 아닙니다.");
                }
              } catch (error) {
                if (sequence === loadSequence) showError(error);
              } finally {
                unlock.disabled = false;
              }
            });
            row.append(unlock);
          } else {
            const activity = item.lastLoginAt
              ? `마지막 로그인 ${formatDate(item.lastLoginAt)}`
              : `로그인 기록 없음 · 가입일 ${formatDate(item.createdAt)}`;
            row.append(element("span", { text: ` · ${activity}` }));
          }
        }
        rows.append(row);
      }

      const pageButton = (label, nextPage) => {
        const button = element("button", { text: label });
        button.type = "button";
        button.addEventListener("click", () => void load(nextPage));
        pager.append(button);
      };
      if (page > 1) pageButton("이전", page - 1);
      pager.append(element("span", { text: `${page} 페이지` }));
      if (result.hasMore) pageButton("다음", page + 1);
    } catch (error) {
      if (sequence === loadSequence) showError(error);
    }
  };

  nav.addEventListener("click", () => void load());
  view.addEventListener("change", () => void load());
  nav.hidden = false;
};

initSecurityPanel();


const loadAdminOperations = async () => {
  if (!sessionAuth || readOnly) return;
  const panel = document.querySelector("[data-admin-operations]");
  if (!panel) return;
  const version = panel.querySelector("[data-operations-version]");
  const cleanup = panel.querySelector("[data-operations-cleanup]");
  panel.hidden = false;

  try {
    const result = await apiFetch("/operations");
    version.textContent = `배포 버전 ${result.sourceRevision ?? "확인 불가"}`;
    const lastRun = result.lastExpiryCleanup;
    cleanup.textContent = lastRun
      ? `마지막 만료 정리 ${formatDate(lastRun.completedAt)} (KST) · ${lastRun.processedCount}건 처리`
      : "성공한 만료 정리 기록이 없습니다.";
  } catch {
    version.textContent = "배포 버전 확인 불가";
    cleanup.textContent = "만료 정리 기록을 불러오지 못했습니다.";
  }
};

void loadAdminOperations();
