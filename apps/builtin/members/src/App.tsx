import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import {
  CAP_MEMBERS_MANAGE,
  spacekernel,
  type GrantAudienceInput,
  type GrantableRole,
  type MemberInfo,
  type MemberRole,
  type SpaceGrantInfo,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelMeta } from "@spacekernel/sdk-solid";
import {
  EmptyState,
  NsButton,
  NsDialog,
  NsIconButton,
  RefreshCwIcon,
} from "@spacekernel/ui";
import {
  InviteCard,
  type InviteAudienceDraft,
  type InviteExpiryDraft,
} from "./components/InviteCard";
import { MemberRow } from "./components/MemberRow";
import { getMembersDict } from "./locales";

function invitableRoles(spaceRole?: MemberRole): GrantableRole[] {
  if (spaceRole === "Owner") return ["Manager", "Editor", "Viewer"];
  if (spaceRole === "Manager") return ["Editor", "Viewer"];
  return [];
}

function roleRank(m: MemberInfo): number {
  switch (m.role) {
    case "Owner":
      return 0;
    case "Manager":
      return 1;
    case "Editor":
      return 2;
    case "Viewer":
      return 3;
  }
}

function shortHex(hex: string): string {
  if (hex.length <= 12) return hex;
  return `${hex.slice(0, 6)}…${hex.slice(-6)}`;
}

function formatExpiryTimestamp(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function resolveAudienceInput(draft: InviteAudienceDraft): GrantAudienceInput | null {
  if (draft.kind === "targeted") {
    const trimmed = draft.targetUserHex.trim();
    if (trimmed.length === 0) return null;
    return { kind: "targeted", targetUserHex: trimmed };
  }
  switch (draft.maxUses.kind) {
    case "single":
      return { kind: "open", maxUses: 1 };
    case "unlimited":
      return { kind: "open", maxUses: null };
    case "custom": {
      const parsed = Number.parseInt(draft.maxUses.raw.trim(), 10);
      return {
        kind: "open",
        maxUses: Number.isFinite(parsed) && parsed >= 1 ? parsed : 1,
      };
    }
  }
}

function resolveExpiresAtUnixSecs(draft: InviteExpiryDraft): number | null {
  let offsetSecs: number | null;
  switch (draft.kind) {
    case "never":
      offsetSecs = null;
      break;
    case "1h":
      offsetSecs = 3600;
      break;
    case "24h":
      offsetSecs = 86400;
      break;
    case "7d":
      offsetSecs = 7 * 86400;
      break;
    case "custom": {
      const raw = Number.parseInt(draft.raw.trim(), 10);
      const count = Number.isFinite(raw) && raw >= 1 ? raw : 1;
      const mult =
        draft.unit === "minutes" ? 60 : draft.unit === "hours" ? 3600 : 86400;
      offsetSecs = count * mult;
      break;
    }
  }
  if (offsetSecs === null) return null;
  return Math.floor(Date.now() / 1000) + offsetSecs;
}

const MEMBER_ROW_STRIDE = 72;
const VIRTUAL_OVERSCAN = 6;

export function App() {
  const locale = useLocale();
  const meta = useSpaceKernelMeta();
  const dict = createMemo(() => getMembersDict(locale()));

  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [selectedSpaceHex, setSelectedSpaceHex] = createSignal<string | null>(null);
  const [members, setMembers] = createSignal<MemberInfo[]>([]);
  const [grants, setGrants] = createSignal<SpaceGrantInfo[]>([]);
  const [selectedRole, setSelectedRole] = createSignal<GrantableRole>("Editor");
  const [audienceDraft, setAudienceDraft] = createSignal<InviteAudienceDraft>({
    kind: "open",
    maxUses: { kind: "single" },
  });
  const [expiryDraft, setExpiryDraft] = createSignal<InviteExpiryDraft>({
    kind: "never",
  });
  const [revokingId, setRevokingId] = createSignal<string | null>(null);
  const [searchQuery, setSearchQuery] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [lastInviteShortId, setLastInviteShortId] = createSignal<string | null>(null);
  const [copiedUserHex, setCopiedUserHex] = createSignal<string | null>(null);
  const [listOffsetTop, setListOffsetTop] = createSignal(0);
  const [editModal, setEditModal] = createSignal<
    | { kind: "none" }
    | {
        kind: "spaceNickname";
        draft: string;
        hasOverride: boolean;
        saving: boolean;
      }
    | {
        kind: "alias";
        targetUserHex: string;
        draft: string;
        hasExistingAlias: boolean;
        saving: boolean;
      }
  >({ kind: "none" });

  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let scrollBodyEl: HTMLDivElement | undefined;
  let membersListEl: HTMLDivElement | undefined;
  let refreshSeq = 0;

  const collaborativeSpaces = createMemo(() =>
    spaces().filter((s) => !s.isPersonal),
  );
  const activeSpace = createMemo<SpaceStatusSummary | null>(() => {
    const list = collaborativeSpaces();
    const cur = selectedSpaceHex()?.toLowerCase();
    if (cur) {
      const matched = list.find((s) => s.spaceHex.toLowerCase() === cur);
      if (matched) return matched;
    }
    return list[0] ?? null;
  });
  const allowedRoles = createMemo(() =>
    invitableRoles(activeSpace()?.role ?? meta().env.spaceRole),
  );
  const canManage = createMemo(() =>
    meta().capabilities.includes(CAP_MEMBERS_MANAGE),
  );
  const canInvite = createMemo(
    () => activeSpace() !== null && allowedRoles().length > 0 && canManage(),
  );
  const selfHex = createMemo(() => String(meta().env.userHex || "").toLowerCase());

  createEffect(() => {
    const roles = allowedRoles();
    const fallback = roles[0];
    if (fallback !== undefined && !roles.includes(selectedRole())) {
      setSelectedRole(roles.includes("Editor") ? "Editor" : fallback);
    }
  });

  const sortedMembers = createMemo(() => {
    const self = selfHex();
    return members()
      .slice()
      .sort((a, b) => {
        const ra = roleRank(a);
        const rb = roleRank(b);
        if (ra !== rb) return ra - rb;
        const aSelf = String(a.userHex || "").toLowerCase() === self;
        const bSelf = String(b.userHex || "").toLowerCase() === self;
        if (aSelf !== bSelf) return aSelf ? -1 : 1;
        return String(a.userHex || "").localeCompare(String(b.userHex || ""));
      });
  });

  const filteredMembers = createMemo(() => {
    const sorted = sortedMembers();
    const query = searchQuery().trim().toLowerCase();
    if (!query) return sorted;
    const d = dict();
    return sorted.filter((m) => {
      const id = String(m.userHex || "").toLowerCase();
      const roleText = (d.roles[m.role] || m.role).toLowerCase();
      const display = String(m.displayName || "").toLowerCase();
      const profile = String(m.profileName || "").toLowerCase();
      const alias = String(m.localAlias || "").toLowerCase();
      return (
        id.includes(query) ||
        roleText.includes(query) ||
        display.includes(query) ||
        profile.includes(query) ||
        alias.includes(query)
      );
    });
  });

  const memberVirtualizer = createVirtualizer({
    get count() {
      return filteredMembers().length;
    },
    getScrollElement: () => scrollBodyEl ?? null,
    estimateSize: () => MEMBER_ROW_STRIDE,
    overscan: VIRTUAL_OVERSCAN,
    get scrollMargin() {
      return listOffsetTop();
    },
  });

  function syncListOffset() {
    if (!scrollBodyEl || !membersListEl) return;
    const bodyRect = scrollBodyEl.getBoundingClientRect();
    const listRect = membersListEl.getBoundingClientRect();
    const nextOffset = Math.max(
      0,
      Math.round(listRect.top - bodyRect.top + scrollBodyEl.scrollTop),
    );
    if (nextOffset !== listOffsetTop()) {
      setListOffsetTop(nextOffset);
    }
  }

  async function refreshMembers(targetSpaceHex?: string | null) {
    const seq = ++refreshSeq;
    const spHex = (targetSpaceHex ?? activeSpace()?.spaceHex ?? "").trim();
    if (!spHex) {
      setMembers([]);
      setGrants([]);
      setErrorMsg(null);
      return;
    }
    try {
      const list = await spacekernel.members.list({ spaceHex: spHex });
      if (seq !== refreshSeq) return;
      setMembers(Array.isArray(list) ? list : []);
      if (canManage()) {
        const g = await spacekernel.members.listGrants({ spaceHex: spHex });
        if (seq !== refreshSeq) return;
        setGrants(Array.isArray(g) ? g : []);
      } else {
        setGrants([]);
      }
      setErrorMsg(null);
    } catch (err) {
      if (seq !== refreshSeq) return;
      setErrorMsg(err instanceof Error ? err.message : dict().loadFailed);
    }
  }

  function applySpaceList(nextList: SpaceStatusSummary[]) {
    setSpaces(nextList);
    const shared = nextList.filter((s) => !s.isPersonal);
    const cur = selectedSpaceHex()?.toLowerCase();
    if (!cur || !shared.some((s) => s.spaceHex.toLowerCase() === cur)) {
      const nextHex = shared[0]?.spaceHex ?? null;
      setSelectedSpaceHex(nextHex);
      refreshMembers(nextHex).catch(() => {});
    } else {
      refreshMembers(selectedSpaceHex()).catch(() => {});
    }
  }

  async function copyPublicId(userHex: string) {
    let ok = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(userHex);
        ok = true;
      } catch {
        // Fallback below.
      }
    }
    if (!ok) {
      try {
        const ta = document.createElement("textarea");
        ta.value = userHex;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        ta.remove();
      } catch {
        // Ignore fallback error.
      }
    }
    if (ok) {
      setCopiedUserHex(userHex);
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        setCopiedUserHex(null);
      }, 1500);
    }
  }

  async function createInvite() {
    const spHex = activeSpace()?.spaceHex;
    if (busy() || !spHex) return;
    const audience = resolveAudienceInput(audienceDraft());
    if (!audience) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await spacekernel.members.createInvite({
        role: selectedRole(),
        audience,
        expiresAtUnixSecs: resolveExpiresAtUnixSecs(expiryDraft()),
        spaceHex: spHex,
      });
      if (res.status === "created") {
        setLastInviteShortId(res.invitationHex.slice(0, 8));
        await refreshMembers(spHex);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : dict().inviteFailed);
    } finally {
      setBusy(false);
    }
  }

  async function revokeGrant(grantIdHex: string) {
    const spHex = activeSpace()?.spaceHex;
    if (revokingId() === grantIdHex || !spHex) return;
    setRevokingId(grantIdHex);
    setErrorMsg(null);
    try {
      await spacekernel.members.revokeGrant(grantIdHex, { spaceHex: spHex });
      await refreshMembers(spHex);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : dict().revokeFailed);
    } finally {
      setRevokingId(null);
    }
  }

  async function saveSpaceNickname(value: string | null) {
    const spHex = activeSpace()?.spaceHex;
    const cur = editModal();
    if (!spHex || cur.kind !== "spaceNickname" || cur.saving) return;
    setEditModal({ ...cur, saving: true });
    setErrorMsg(null);
    try {
      const trimmed = value === null ? null : value.trim() || null;
      await spacekernel.members.setSpaceProfile(trimmed, { spaceHex: spHex });
      setEditModal({ kind: "none" });
      await refreshMembers(spHex);
    } catch (err) {
      setEditModal({ ...cur, saving: false });
      setErrorMsg(err instanceof Error ? err.message : dict().saveFailed);
    }
  }

  async function saveMemberAlias(value: string | null) {
    const spHex = activeSpace()?.spaceHex;
    const cur = editModal();
    if (cur.kind !== "alias" || cur.saving) return;
    setEditModal({ ...cur, saving: true });
    setErrorMsg(null);
    try {
      const trimmed = value === null ? null : value.trim() || null;
      await spacekernel.members.setAlias(cur.targetUserHex, trimmed);
      setEditModal({ kind: "none" });
      await refreshMembers(spHex);
    } catch (err) {
      setEditModal({ ...cur, saving: false });
      setErrorMsg(err instanceof Error ? err.message : dict().saveFailed);
    }
  }

  function grantStatusLabel(g: SpaceGrantInfo): string {
    const d = dict();
    switch (g.lifecycle) {
      case "revoked":
        return d.grantStatusRevoked;
      case "expired":
        return d.grantStatusExpired;
      case "exhausted":
        return d.grantStatusExhausted;
      case "active":
        return d.grantStatusActive;
    }
  }

  createEffect(() => {
    canInvite();
    canManage();
    grants().length;
    errorMsg();
    filteredMembers().length;
    requestAnimationFrame(() => syncListOffset());
  });

  onMount(() => {
    syncListOffset();
    let resizeObs: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined" && scrollBodyEl) {
      resizeObs = new ResizeObserver(() => syncListOffset());
      resizeObs.observe(scrollBodyEl);
      if (membersListEl) resizeObs.observe(membersListEl);
    }
    const onResize = () => syncListOffset();
    window.addEventListener("resize", onResize);

    const offSpace = spacekernel.onSpaceChange(() => {
      refreshMembers().catch(() => {});
    });
    const offSpacesList = spacekernel.spaces.subscribe((nextSpaces) => {
      applySpaceList(nextSpaces);
    });
    onCleanup(() => {
      if (copyTimer) clearTimeout(copyTimer);
      resizeObs?.disconnect();
      window.removeEventListener("resize", onResize);
      offSpace();
      offSpacesList();
    });
    spacekernel.ready().then(async () => {
      const list = await spacekernel.spaces.list().catch(() => [] as SpaceStatusSummary[]);
      applySpaceList(Array.isArray(list) ? list : []);
    });
  });

  return (
    <div class="members-shell">
      <Show when={collaborativeSpaces().length > 0}>
        <nav
          class="members-space-rail"
          data-testid="members-space-rail"
          aria-label="Spaces"
        >
          <For each={collaborativeSpaces()}>
            {(sp) => {
              const selected = () =>
                activeSpace()?.spaceHex.toLowerCase() === sp.spaceHex.toLowerCase();
              const monogram = () =>
                (sp.name.trim().slice(0, 1) || "S").toUpperCase();
              return (
                <button
                  type="button"
                  data-testid={`members-space-${sp.spaceHex.slice(0, 8)}`}
                  data-space-name={sp.name}
                  class={`members-space-pill${selected() ? " active" : ""}`}
                  title={`${sp.name} · ${dict().roles[sp.role] || sp.role}`}
                  aria-label={sp.name}
                  aria-pressed={selected()}
                  onClick={() => {
                    setSelectedSpaceHex(sp.spaceHex);
                    setLastInviteShortId(null);
                    refreshMembers(sp.spaceHex).catch(() => {});
                  }}
                >
                  <span>{monogram()}</span>
                </button>
              );
            }}
          </For>
        </nav>
      </Show>

      <main class="members-main">
        <div class="ns-bar">
          <span
            class="min-w-0 truncate text-[0.9375rem] font-bold text-ui-ink"
            id="membersTitle"
          >
            {activeSpace()?.name || dict().title}
          </span>
          <Show when={activeSpace()}>
            {(sp) => (
              <span class="ns-pill shrink-0">
                {dict().roles[sp().role] || sp().role}
              </span>
            )}
          </Show>
          <span class="ns-pill" id="memberCountPill">
            {String(members().length)}
          </span>
          <span class="min-w-2 flex-1" />
          <input
            type="search"
            class="ns-input min-h-8 w-[clamp(108px,32vw,190px)] min-w-0 px-3 py-1 text-[0.7813rem]"
            id="searchInput"
            placeholder={dict().searchPlaceholder}
            value={searchQuery()}
            onInput={(e) => setSearchQuery(e.currentTarget.value)}
          />
          <NsIconButton
            id="refreshBtn"
            size="sm"
            title={dict().refresh}
            aria-label={dict().refresh}
            onClick={() => {
              refreshMembers().catch(() => {});
            }}
          >
            <RefreshCwIcon size={16} strokeWidth={2} />
          </NsIconButton>
        </div>

        <div
          class="flex min-h-0 flex-1 flex-col overflow-y-auto px-5 py-[18px] max-[600px]:p-3.5"
          ref={scrollBodyEl}
        >
        <div class="mx-auto flex w-full max-w-[55rem] flex-col gap-[18px]">
        <Show
          when={activeSpace() !== null}
          fallback={<EmptyState title={dict().noCollaborativeSpaces} />}
        >
        <div
          class={
            errorMsg()
              ? "ns-banner warn rounded-ui-md border border-ui-border"
              : "hidden"
          }
          id="errorBanner"
        >
          {errorMsg() || ""}
        </div>

        <InviteCard
          visible={canInvite()}
          roles={allowedRoles()}
          selectedRole={selectedRole()}
          audience={audienceDraft()}
          expiry={expiryDraft()}
          busy={busy()}
          lastInviteShortId={lastInviteShortId()}
          dict={dict()}
          onSelectRole={(r) => setSelectedRole(r)}
          onChangeAudience={(next) => setAudienceDraft(next)}
          onChangeExpiry={(next) => setExpiryDraft(next)}
          onCreateInvite={() => {
            createInvite().catch(() => {});
          }}
        />

        <Show when={canManage()}>
          <section class="flex flex-col gap-2.5">
            <div
              class="text-[0.75rem] font-bold tracking-[0.03em] text-ui-muted uppercase"
              id="grantsTitle"
            >
              {dict().grantsTitle}
            </div>
            <div class="flex flex-col gap-2" id="grantsList">
              <Show
                when={grants().length > 0}
                fallback={<EmptyState title={dict().noGrants} />}
              >
                <For each={grants()}>
                  {(g) => (
                    <div
                      class="flex items-center justify-between gap-3 rounded-ui-md border border-ui-border bg-ui-surface-low px-3.5 py-3 max-[600px]:flex-wrap"
                      data-grant-id={g.grantIdHex}
                    >
                      <div class="flex min-w-0 flex-1 flex-col gap-1">
                        <div class="inline-flex flex-wrap items-center justify-start gap-1.5">
                          <span class="ns-mono text-[0.7813rem] font-bold">
                            #{String(g.grantIdHex).slice(0, 8)}
                          </span>
                          <span class="ns-pill">
                            {dict().roles[g.role] || g.role}
                          </span>
                          <span class="ns-pill">
                            {grantStatusLabel(g)}
                          </span>
                        </div>
                        <div class="flex flex-wrap gap-2.5 text-[0.75rem] text-ui-muted">
                          <span>
                            {g.audience.kind === "open"
                              ? dict().audienceOpen
                              : shortHex(g.audience.targetUserHex)}
                          </span>
                          <Show
                            when={g.audience.kind === "open" ? g.audience : null}
                          >
                            {(openAud) => (
                              <span>
                                {openAud().maxUses !== null
                                  ? dict().usesSummary(g.uses, openAud().maxUses!)
                                  : dict().usesUnlimited(g.uses)}
                              </span>
                            )}
                          </Show>
                          <Show when={g.expiresAtUnixSecs !== null}>
                            <span>
                              {dict().expiryAt(
                                formatExpiryTimestamp(Number(g.expiresAtUnixSecs)),
                              )}
                            </span>
                          </Show>
                        </div>
                      </div>
                      <Show when={g.lifecycle !== "revoked"}>
                        <NsButton
                          variant="text"
                          disabled={revokingId() === g.grantIdHex}
                          onClick={() => {
                            revokeGrant(g.grantIdHex).catch(() => {});
                          }}
                        >
                          {dict().revoke}
                        </NsButton>
                      </Show>
                    </div>
                  )}
                </For>
              </Show>
            </div>
          </section>
        </Show>

        <section class="flex flex-col gap-2.5">
          <div
            class="text-[0.75rem] font-bold tracking-[0.03em] text-ui-muted uppercase"
            id="listTitle"
          >
            {dict().listTitle}
          </div>
          <div class="flex flex-col gap-0" id="membersList" ref={membersListEl}>
            <Show
              when={filteredMembers().length > 0}
              fallback={<EmptyState title={dict().noMembers} />}
            >
              <div
                class="relative w-full"
                style={{ height: `${memberVirtualizer.getTotalSize()}px` }}
              >
                <For each={memberVirtualizer.getVirtualItems()}>
                  {(virtualRow) => {
                    const m = () => filteredMembers()[virtualRow.index];
                    return (
                      <Show when={m()}>
                        {(member) => (
                          <div
                            class="box-border h-[72px] pb-2"
                            data-index={virtualRow.index}
                            style={{
                              position: "absolute",
                              top: "0",
                              left: "0",
                              width: "100%",
                              height: `${virtualRow.size}px`,
                              transform: `translateY(${virtualRow.start - memberVirtualizer.options.scrollMargin}px)`,
                            }}
                          >
                            <MemberRow
                              member={member()}
                              isSelf={
                                !!selfHex() &&
                                String(member().userHex || "").toLowerCase() === selfHex()
                              }
                              canEditIdentity={canManage()}
                              copied={copiedUserHex() === member().userHex}
                              dict={dict()}
                              onCopy={(id) => {
                                copyPublicId(id).catch(() => {});
                              }}
                              onEditSpaceNickname={(m) => {
                                setEditModal({
                                  kind: "spaceNickname",
                                  draft: m.profileName || m.displayName || "",
                                  hasOverride: Boolean(m.hasSpaceOverride),
                                  saving: false,
                                });
                              }}
                              onEditAlias={(m) => {
                                setEditModal({
                                  kind: "alias",
                                  targetUserHex: m.userHex,
                                  draft: m.localAlias || "",
                                  hasExistingAlias: Boolean(m.localAlias),
                                  saving: false,
                                });
                              }}
                            />
                          </div>
                        )}
                      </Show>
                    );
                  }}
                </For>
              </div>
            </Show>
          </div>
        </section>
        </Show>
        </div>
        </div>
      </main>

      <NsDialog
        open={editModal().kind !== "none"}
        onOpenChange={(open) => {
          if (!open) setEditModal({ kind: "none" });
        }}
        size="sm"
        title={
          editModal().kind === "spaceNickname"
            ? dict().editSpaceNickname
            : dict().editAlias
        }
        description={
          editModal().kind === "spaceNickname"
            ? dict().editSpaceNicknameDesc
            : dict().editAliasDesc
        }
        footer={
          <div class="flex w-full items-center justify-between gap-2">
            <div>
              <Show
                when={
                  editModal().kind === "spaceNickname" &&
                  (editModal() as { hasOverride?: boolean }).hasOverride
                }
              >
                <NsButton
                  variant="text"
                  disabled={
                    editModal().kind === "spaceNickname" &&
                    (editModal() as { saving: boolean }).saving
                  }
                  onClick={() => {
                    saveSpaceNickname(null).catch(() => {});
                  }}
                >
                  {dict().resetToDefault}
                </NsButton>
              </Show>
              <Show
                when={
                  editModal().kind === "alias" &&
                  (editModal() as { hasExistingAlias?: boolean }).hasExistingAlias
                }
              >
                <NsButton
                  variant="text"
                  disabled={
                    editModal().kind === "alias" &&
                    (editModal() as { saving: boolean }).saving
                  }
                  onClick={() => {
                    saveMemberAlias(null).catch(() => {});
                  }}
                >
                  {dict().clearAlias}
                </NsButton>
              </Show>
            </div>
            <div class="flex items-center gap-2">
              <NsButton
                variant="text"
                onClick={() => setEditModal({ kind: "none" })}
              >
                {dict().cancel}
              </NsButton>
              <NsButton
                variant="primary"
                disabled={
                  editModal().kind !== "none" &&
                  (editModal() as { saving: boolean }).saving
                }
                onClick={() => {
                  const cur = editModal();
                  if (cur.kind === "spaceNickname") {
                    saveSpaceNickname(cur.draft).catch(() => {});
                  } else if (cur.kind === "alias") {
                    saveMemberAlias(cur.draft).catch(() => {});
                  }
                }}
              >
                {dict().save}
              </NsButton>
            </div>
          </div>
        }
      >
        <input
          type="text"
          class="ns-input w-full"
          maxLength={64}
          placeholder={
            editModal().kind === "spaceNickname"
              ? dict().spaceNicknamePlaceholder
              : dict().aliasPlaceholder
          }
          value={
            editModal().kind !== "none"
              ? (editModal() as { draft: string }).draft
              : ""
          }
          onInput={(e) => {
            const val = e.currentTarget.value;
            setEditModal((cur) =>
              cur.kind === "none" ? cur : { ...cur, draft: val },
            );
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              const cur = editModal();
              if (cur.kind === "spaceNickname") {
                saveSpaceNickname(cur.draft).catch(() => {});
              } else if (cur.kind === "alias") {
                saveMemberAlias(cur.draft).catch(() => {});
              }
            }
          }}
        />
      </NsDialog>
    </div>
  );
}
