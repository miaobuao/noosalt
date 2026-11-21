import { Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  isNoosaltError,
  noosalt,
  type FileVersion,
  type OpenTarget,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import { SegmentedControl } from "@noosalt/ui";
import { HistoryList } from "./components/HistoryList";
import { getTextEditorDict } from "./locales";

function tryDecodeUtf8(bytes: Uint8Array): string | null {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function App() {
  const locale = useLocale();
  const env = useNoosaltEnv();
  const dict = createMemo(() => getTextEditorDict(locale()));

  const [target, setTarget] = createSignal<OpenTarget | null>(null);
  const [savedText, setSavedText] = createSignal("");
  const [draftText, setDraftText] = createSignal("");
  const [isBinary, setIsBinary] = createSignal(false);
  const [binarySize, setBinarySize] = createSignal(0);
  const [loadedVersionHex, setLoadedVersionHex] = createSignal<string | null>(null);
  const [activeTab, setActiveTab] = createSignal<"content" | "history">("content");
  const [remoteBannerKind, setRemoteBannerKind] = createSignal<
    "updated" | "conflict" | "removed" | null
  >(null);
  const [saveError, setSaveError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [isSyncing, setIsSyncing] = createSignal(false);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);

  let openSeq = 0;
  let syncRetryTimer: ReturnType<typeof setTimeout> | null = null;

  function clearSyncRetryTimer() {
    if (syncRetryTimer !== null) {
      clearTimeout(syncRetryTimer);
      syncRetryTimer = null;
    }
  }

  const canWrite = createMemo(() => {
    if (env().canWriteSpace === false) return false;
    const t = target();
    if (!t) return true;
    return !!t.writable;
  });

  const isDirty = createMemo(() => {
    if (isBinary() || isSyncing() || loadError()) return false;
    return draftText() !== savedText();
  });

  const canSave = createMemo(() => {
    if (
      !canWrite() ||
      activeTab() !== "content" ||
      isBinary() ||
      isSyncing() ||
      !!loadError() ||
      saving()
    ) {
      return false;
    }
    return target() ? isDirty() : true;
  });

  async function loadHistory() {
    const tgt = target();
    if (!tgt || !tgt.path) {
      setVersions([]);
      return;
    }
    try {
      const list = await noosalt.vfs.history(tgt.path);
      setVersions(list || []);
    } catch {
      setVersions([]);
    }
  }

  async function loadTargetFile(nextTarget: OpenTarget, preserveDraft = false) {
    if (!nextTarget || !nextTarget.path) return;
    clearSyncRetryTimer();
    const seq = ++openSeq;
    const prev = target();
    const isNewTarget = !prev || prev.path !== nextTarget.path;
    setTarget(nextTarget);
    if (isNewTarget || isSyncing() || loadError()) {
      setIsSyncing(true);
      setLoadError(null);
      setSaveError(null);
      setIsBinary(false);
      setLoadedVersionHex(null);
      setRemoteBannerKind(null);
    }

    try {
      const [st, bytes] = await Promise.all([
        noosalt.vfs.stat(nextTarget.path),
        noosalt.vfs.readBytes(nextTarget.path),
      ]);
      const cur = target();
      if (seq !== openSeq || !cur || cur.path !== nextTarget.path) return;
      const decoded = tryDecodeUtf8(bytes);

      setIsSyncing(false);
      setLoadError(null);
      setSaveError(null);
      setLoadedVersionHex(st.versionHex || null);
      setRemoteBannerKind(null);
      if (decoded === null) {
        setIsBinary(true);
        setBinarySize(typeof st.size === "number" ? st.size : bytes.length);
        setSavedText("");
        setDraftText("");
      } else {
        setIsBinary(false);
        setBinarySize(bytes.length);
        setSavedText(decoded);
        if (!preserveDraft) {
          setDraftText(decoded);
        }
      }
      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      const cur = target();
      if (seq !== openSeq || !cur || cur.path !== nextTarget.path) return;
      const msg = err instanceof Error ? err.message : String(err);
      if (
        isNoosaltError(err, "MissingObject") ||
        /missingObject|still syncing/i.test(msg)
      ) {
        setIsSyncing(true);
        setLoadError(null);
        setLoadedVersionHex(null);
        syncRetryTimer = setTimeout(() => {
          syncRetryTimer = null;
          const active = target();
          if (active && active.path === nextTarget.path && isSyncing()) {
            loadTargetFile(active, false).catch(() => {});
          }
        }, 1000);
      } else {
        setIsSyncing(false);
        setLoadError(msg);
      }
    }
  }

  async function saveCurrentFile() {
    if (!canWrite() || isBinary() || isSyncing() || loadError() || saving()) return;
    const curTarget = target();
    if (!curTarget) {
      setSaving(true);
      try {
        const text = draftText();
        const createdTarget = await noosalt.sys.saveAs("untitled.txt", text);
        if (createdTarget && createdTarget.path) {
          setTarget(createdTarget);
          setSavedText(text);
          const st = await noosalt.vfs.stat(createdTarget.path).catch(() => null);
          setLoadedVersionHex(st && st.versionHex ? st.versionHex : null);
          setRemoteBannerKind(null);
        }
      } catch {
        // Cancelled or rejected.
      } finally {
        setSaving(false);
      }
      return;
    }

    if (!isDirty()) return;
    setSaving(true);
    setSaveError(null);
    try {
      const nextText = draftText();
      const nextVer = await noosalt.vfs.writeCas(
        curTarget.path,
        nextText,
        loadedVersionHex(),
      );
      setSavedText(nextText);
      if (nextVer) {
        setLoadedVersionHex(nextVer);
      } else {
        const st = await noosalt.vfs.stat(curTarget.path).catch(() => null);
        if (st?.versionHex) setLoadedVersionHex(st.versionHex);
      }
      setRemoteBannerKind(null);
      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      if (isNoosaltError(err, "Conflict")) {
        setRemoteBannerKind("conflict");
      } else {
        setSaveError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleRemoteSync() {
    const cur = target();
    if (!cur || !cur.path) return;
    if (isSyncing() || loadError()) {
      clearSyncRetryTimer();
      await loadTargetFile(cur, false);
      return;
    }
    try {
      const st = await noosalt.vfs.stat(cur.path);
      if (st.versionHex && st.versionHex !== loadedVersionHex()) {
        if (isDirty()) {
          setRemoteBannerKind("updated");
        } else {
          await loadTargetFile(cur, false);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isNoosaltError(err, "NotFound") || /notFound|not found/i.test(msg)) {
        setRemoteBannerKind("removed");
      }
    }
  }

  onMount(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        saveCurrentFile().catch(() => {});
      }
    };
    document.addEventListener("keydown", onKeyDown);

    const offSpace = noosalt.onSpaceChange(() => {
      handleRemoteSync().catch(() => {});
    });
    const offTarget = noosalt.onOpenTarget((nextTarget) => {
      if (nextTarget && nextTarget.path) {
        setActiveTab("content");
        loadTargetFile(nextTarget, false).catch(() => {});
      }
    });

    onCleanup(() => {
      clearSyncRetryTimer();
      document.removeEventListener("keydown", onKeyDown);
      offSpace();
      offTarget();
    });

    noosalt.ready().then((readyMeta) => {
      const initial = readyMeta && readyMeta.launchTarget;
      if (initial && initial.path) {
        loadTargetFile(initial, false).catch(() => {});
      }
    });
  });

  const showStatus = () =>
    activeTab() === "content" && (isSyncing() || !!loadError());

  return (
    <div class="editor-wrap">
      <div class="ns-bar">
        <div class="file-title-group">
          <span class="file-title ns-truncate" id="activeFileTitle">
            {target() ? target()!.name : dict().untitled}
          </span>
          <span
            class={`ns-pill ns-truncate${target()?.displayPath ? "" : " hidden"}`}
            id="pathHintPill"
            style={{ "max-width": "200px" }}
          >
            {target()?.displayPath || ""}
          </span>
          <span
            class={`ns-dot-unsaved${isDirty() ? "" : " hidden"}`}
            id="unsavedDot"
            title={dict().unsaved}
          />
        </div>

        <SegmentedControl
          value={activeTab()}
          onChange={(next) => {
            if (next === "history") {
              if (!target()) return;
              setActiveTab("history");
              loadHistory().catch(() => {});
            } else {
              setActiveTab("content");
            }
          }}
          options={[
            { id: "tabContentBtn", value: "content", label: dict().content },
            {
              id: "tabHistoryBtn",
              value: "history",
              label: dict().history,
              disabled: !target(),
            },
          ]}
        />

        <button
          type="button"
          id="saveBtn"
          class={`${
            isDirty() || (!target() && canWrite())
              ? "ns-btn ns-btn-primary"
              : "ns-btn ns-btn-tonal"
          }${canWrite() ? "" : " hidden"}`}
          disabled={!canSave()}
          onClick={() => {
            saveCurrentFile().catch(() => {});
          }}
        >
          {target() ? dict().save : dict().saveAs}
        </button>
      </div>

      <div
        class={`ns-banner${
          remoteBannerKind() === "removed" ||
          remoteBannerKind() === "conflict" ||
          !!saveError()
            ? " warn"
            : remoteBannerKind() === "updated"
              ? ""
              : " hidden"
        }`}
        id="remoteBanner"
      >
        <span style={{ flex: "1" }} id="remoteBannerText">
          {saveError()
            ? saveError()!
            : remoteBannerKind() === "conflict"
              ? dict().remoteConflict
              : remoteBannerKind() === "updated"
                ? dict().remoteUpdated
                : remoteBannerKind() === "removed"
                  ? dict().remoteRemoved
                  : ""}
        </span>
        <button
          type="button"
          class={`ns-btn ns-btn-text${
            remoteBannerKind() === "updated" || remoteBannerKind() === "conflict"
              ? ""
              : " hidden"
          }`}
          id="reloadFileBtn"
          style={{ "min-height": "28px" }}
          onClick={() => {
            const cur = target();
            if (cur) loadTargetFile(cur, false).catch(() => {});
          }}
        >
          {dict().reload}
        </button>
      </div>

      <textarea
        id="editor"
        class={`ns-textarea${
          activeTab() !== "content" || isBinary() || showStatus()
            ? " hidden"
            : ""
        }`}
        placeholder={dict().startWriting}
        readOnly={!canWrite()}
        value={draftText()}
        onInput={(e) => {
          if (saveError()) setSaveError(null);
          setDraftText(e.currentTarget.value);
        }}
      />

      <div
        class={`ns-empty${
          activeTab() === "content" && isBinary() && !showStatus()
            ? ""
            : " hidden"
        }`}
        id="binaryView"
      >
        <div class="status-card ns-card">
          <div class="ns-empty-icon">
            <svg
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.9"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
          </div>
          <div
            class="file-title ns-truncate"
            style={{ "max-width": "100%" }}
            id="binaryTitle"
          >
            {target()?.name || ""}
          </div>
          <div class="ns-muted" id="binaryMeta">
            {dict().binaryLabel(binarySize())}
          </div>
        </div>
      </div>

      <div
        class={`ns-empty${showStatus() ? "" : " hidden"}`}
        id="fileStatusView"
      >
        <div class="status-card ns-card">
          <div class="ns-empty-icon">
            <svg
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.9"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <polyline points="23 4 23 10 17 10" />
              <polyline points="1 20 1 14 7 14" />
              <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
            </svg>
          </div>
          <div class="ns-empty-title" id="fileStatusText">
            {isSyncing() ? dict().syncingBlocks : loadError() || ""}
          </div>
          <Show when={!isSyncing() && !!loadError()}>
            <button
              type="button"
              class="ns-btn ns-btn-tonal"
              id="retryFileBtn"
              onClick={() => {
                const cur = target();
                if (cur) loadTargetFile(cur, false).catch(() => {});
              }}
            >
              {dict().retry}
            </button>
          </Show>
        </div>
      </div>

      <HistoryList
        versions={versions()}
        myUserHex={env().userHex || ""}
        dict={dict()}
        visible={activeTab() === "history"}
      />
    </div>
  );
}
