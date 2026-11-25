import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import {
  CAP_MEMBERS_MANAGE,
  noosalt,
  type GrantAudienceKind,
  type MemberInfo,
  type MemberRole,
  type SpaceGrantInfo,
} from "@noosalt/sdk";
import { useLocale, useNoosaltMeta } from "@noosalt/sdk-solid";
import {
  EmptyState,
  NsButton,
  NsIconButton,
  RefreshCwIcon,
} from "@noosalt/ui";
import {
  InviteCard,
  type ExpiryPreset,
  type ExpiryUnit,
  type MaxUsesPreset,
} from "./components/InviteCard";
import { MemberRow } from "./components/MemberRow";
import { getMembersDict } from "./locales";

function invitableRoles(spaceRole?: string): MemberRole[] {
  if (spaceRole === "Owner") return ["Manager", "Editor", "Viewer"];
  if (spaceRole === "Manager") return ["Editor", "Viewer"];
  return [];
}

function roleRank(m: MemberInfo): number {
  if (m.isOwner || m.role === "Owner") return 0;
  if (m.role === "Manager") return 1;
  if (m.role === "Editor") return 2;
  return 3;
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

const MEMBER_ROW_STRIDE = 72;
const VIRTUAL_OVERSCAN = 6;

export function App() {
  const locale = useLocale();
  const meta = useNoosaltMeta();
  const dict = createMemo(() => getMembersDict(locale()));

  const [members, setMembers] = createSignal<MemberInfo[]>([]);
  const [grants, setGrants] = createSignal<SpaceGrantInfo[]>([]);
  const [selectedRole, setSelectedRole] = createSignal<MemberRole>("Editor");
  const [audience, setAudience] = createSignal<GrantAudienceKind>("open");
  const [expectedUserHex, setExpectedUserHex] = createSignal("");
  const [maxUsesPreset, setMaxUsesPreset] = createSignal<MaxUsesPreset>("single");
  const [customMaxUses, setCustomMaxUses] = createSignal("5");
  const [expiryPreset, setExpiryPreset] = createSignal<ExpiryPreset>("never");
  const [customExpiry, setCustomExpiry] = createSignal("2");
  const [expiryUnit, setExpiryUnit] = createSignal<ExpiryUnit>("hours");
  const [revokingId, setRevokingId] = createSignal<string | null>(null);
  const [searchQuery, setSearchQuery] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [lastInviteShortId, setLastInviteShortId] = createSignal<string | null>(null);
  const [copiedUserHex, setCopiedUserHex] = createSignal<string | null>(null);
  const [listOffsetTop, setListOffsetTop] = createSignal(0);

  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let scrollBodyEl: HTMLDivElement | undefined;
  let membersListEl: HTMLDivElement | undefined;

  const allowedRoles = createMemo(() => invitableRoles(meta().env?.spaceRole));
  const canManage = createMemo(() =>
    (meta().capabilities || []).includes(CAP_MEMBERS_MANAGE),
  );
  const canInvite = createMemo(() => allowedRoles().length > 0 && canManage());
  const selfHex = createMemo(() => String(meta().env?.userHex || "").toLowerCase());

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
      return id.includes(query) || roleText.includes(query);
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

  async function refreshMembers() {
    try {
      const list = await noosalt.members.list();
      setMembers(Array.isArray(list) ? list : []);
      if (canManage()) {
        const g = await noosalt.members.listGrants();
        setGrants(Array.isArray(g) ? g : []);
      } else {
        setGrants([]);
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : dict().loadFailed);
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

  function resolveMaxUses(): number | null {
    if (audience() !== "open") return null;
    const preset = maxUsesPreset();
    if (preset === "single") return 1;
    if (preset === "unlimited") return null;
    const parsed = Number.parseInt(customMaxUses().trim(), 10);
    return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
  }

  function resolveExpiresAtUnixSecs(): number | null {
    const preset = expiryPreset();
    let offsetSecs: number | null = null;
    if (preset === "1h") offsetSecs = 3600;
    else if (preset === "24h") offsetSecs = 86400;
    else if (preset === "7d") offsetSecs = 7 * 86400;
    else if (preset === "custom") {
      const raw = Number.parseInt(customExpiry().trim(), 10);
      const count = Number.isFinite(raw) && raw >= 1 ? raw : 1;
      const unit = expiryUnit();
      const mult = unit === "minutes" ? 60 : unit === "hours" ? 3600 : 86400;
      offsetSecs = count * mult;
    }
    if (offsetSecs === null) return null;
    return Math.floor(Date.now() / 1000) + offsetSecs;
  }

  async function createInvite() {
    if (busy()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const rawExpected = expectedUserHex().trim();
      const targetUser =
        audience() === "targeted" && rawExpected.length > 0 ? rawExpected : null;
      const res = await noosalt.members.createInvite({
        role: selectedRole(),
        expectedUserHex: targetUser,
        maxUses: targetUser ? null : resolveMaxUses(),
        expiresAtUnixSecs: resolveExpiresAtUnixSecs(),
      });
      if (res && res.created && res.invitationHex) {
        setLastInviteShortId(String(res.invitationHex).slice(0, 8));
        await refreshMembers();
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : dict().inviteFailed);
    } finally {
      setBusy(false);
    }
  }

  async function revokeGrant(grantIdHex: string) {
    if (revokingId() === grantIdHex) return;
    setRevokingId(grantIdHex);
    setErrorMsg(null);
    try {
      await noosalt.members.revokeGrant(grantIdHex);
      await refreshMembers();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : dict().revokeFailed);
    } finally {
      setRevokingId(null);
    }
  }

  function grantStatusLabel(g: SpaceGrantInfo): string {
    const d = dict();
    if (g.revoked) return d.grantStatusRevoked;
    if (g.expired) return d.grantStatusExpired;
    if (g.exhausted) return d.grantStatusExhausted;
    return d.grantStatusActive;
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

    const offSpace = noosalt.onSpaceChange(() => {
      refreshMembers().catch(() => {});
    });
    onCleanup(() => {
      if (copyTimer) clearTimeout(copyTimer);
      resizeObs?.disconnect();
      window.removeEventListener("resize", onResize);
      offSpace();
    });
    noosalt.ready().then(() => {
      refreshMembers().catch(() => {});
    });
  });

  return (
    <>
      <div class="ns-bar">
        <span
          class="text-[15px] font-bold whitespace-nowrap text-ns-ink"
          id="membersTitle"
        >
          {dict().title}
        </span>
        <span class="ns-pill" id="memberCountPill">
          {String(members().length)}
        </span>
        <span class="min-w-2 flex-1" />
        <input
          type="search"
          class="ns-input min-h-8 w-[190px] max-w-[44vw] px-3 py-1 text-[12.5px] max-[600px]:w-[140px]"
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
        class="flex min-h-0 flex-1 flex-col gap-[18px] overflow-y-auto px-5 py-[18px] max-[600px]:p-3.5"
        ref={scrollBodyEl}
      >
        <div
          class={
            errorMsg()
              ? "ns-banner warn rounded-ns-md border border-ns-border"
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
          audience={audience()}
          expectedUserHex={expectedUserHex()}
          maxUsesPreset={maxUsesPreset()}
          customMaxUses={customMaxUses()}
          expiryPreset={expiryPreset()}
          customExpiry={customExpiry()}
          expiryUnit={expiryUnit()}
          busy={busy()}
          lastInviteShortId={lastInviteShortId()}
          dict={dict()}
          onSelectRole={(r) => setSelectedRole(r)}
          onSelectAudience={(a) => {
            setAudience(a);
            if (a === "open") setExpectedUserHex("");
          }}
          onExpectedInput={(v) => setExpectedUserHex(v)}
          onSelectMaxUsesPreset={(p) => setMaxUsesPreset(p)}
          onCustomMaxUsesInput={(v) => setCustomMaxUses(v)}
          onSelectExpiryPreset={(p) => setExpiryPreset(p)}
          onCustomExpiryInput={(v) => setCustomExpiry(v)}
          onSelectExpiryUnit={(u) => setExpiryUnit(u)}
          onCreateInvite={() => {
            createInvite().catch(() => {});
          }}
        />

        <Show when={canManage()}>
          <section class="flex flex-col gap-2.5">
            <div
              class="text-[12px] font-bold tracking-[0.03em] text-ns-muted uppercase"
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
                      class="flex items-center justify-between gap-3 rounded-ns-md border border-ns-border bg-ns-surface-low px-3.5 py-3 max-[600px]:flex-wrap"
                      data-grant-id={g.grantIdHex}
                    >
                      <div class="flex min-w-0 flex-1 flex-col gap-1">
                        <div class="inline-flex flex-wrap items-center justify-start gap-1.5">
                          <span class="ns-mono text-[12.5px] font-bold">
                            #{String(g.grantIdHex).slice(0, 8)}
                          </span>
                          <span class="ns-pill">
                            {dict().roles[g.role] || g.role}
                          </span>
                          <span class="ns-pill">
                            {grantStatusLabel(g)}
                          </span>
                        </div>
                        <div class="flex flex-wrap gap-2.5 text-[12px] text-ns-muted">
                          <span>
                            {g.audienceKind === "open"
                              ? dict().audienceOpen
                              : shortHex(String(g.targetUserHex || ""))}
                          </span>
                          <Show when={g.audienceKind === "open"}>
                            <span>
                              {g.maxUses !== null && g.maxUses !== undefined
                                ? dict().usesSummary(g.uses, g.maxUses)
                                : dict().usesUnlimited(g.uses)}
                            </span>
                          </Show>
                          <Show when={g.expiresAtUnixSecs !== null && g.expiresAtUnixSecs !== undefined}>
                            <span>
                              {dict().expiryAt(
                                formatExpiryTimestamp(Number(g.expiresAtUnixSecs)),
                              )}
                            </span>
                          </Show>
                        </div>
                      </div>
                      <Show when={!g.revoked}>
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
            class="text-[12px] font-bold tracking-[0.03em] text-ns-muted uppercase"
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
                              copied={copiedUserHex() === member().userHex}
                              dict={dict()}
                              onCopy={(id) => {
                                copyPublicId(id).catch(() => {});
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
      </div>
    </>
  );
}
