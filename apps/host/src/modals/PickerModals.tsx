import { createEffect, createMemo, createSignal, For, Show } from "solid-js";
import {
  ArrowUp,
  ChevronRight,
  Download,
  FileText,
  FolderOpen,
  HardDrive,
  Upload,
  User,
  Users,
} from "lucide-solid";
import { SPACE_DATA_DIR } from "@spacekernel/sdk";
import { FileTypeIcon, NsButton, NsIconButton } from "@spacekernel/ui";
import type { HostMessageDict } from "../i18n/en.ts";
import { pickBrowserTargets, sanitizeSuggestedFileName } from "../stage/webHostFiles.ts";
import {
  type HostBridge,
  type OpenResolutionInfo,
  type SpaceInfo,
  type SpacePickerEntryInfo,
} from "../transport/types.ts";
import type {
  OpenWithChoice,
  PortalPickRequest,
  PortalPickResult,
} from "./modalTypes.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function pickDefaultSpace(spaces: SpaceInfo[], initialSpaceHex?: string | null): SpaceInfo | null {
  if (initialSpaceHex) {
    const exact = spaces.find((s) => s.spaceHex.toLowerCase() === initialSpaceHex.toLowerCase());
    if (exact) return exact;
  }
  return spaces.find((s) => !s.isPersonal) ?? spaces[0] ?? null;
}

const PICKER_ROOT_PATH = SPACE_DATA_DIR;

function parentPathOf(subpath: string): string {
  const clean = subpath.replace(/\/+$/, "");
  if (!clean || clean === "/" || clean === PICKER_ROOT_PATH) return PICKER_ROOT_PATH;
  const idx = clean.lastIndexOf("/");
  if (idx <= 0) return PICKER_ROOT_PATH;
  const parent = clean.slice(0, idx);
  return parent.startsWith(PICKER_ROOT_PATH) ? parent : PICKER_ROOT_PATH;
}

function breadcrumbSegments(subpath: string): Array<{ label: string; path: string }> {
  const clean = subpath.replace(/\/+$/, "");
  const relative = clean.startsWith(`${PICKER_ROOT_PATH}/`)
    ? clean.slice(PICKER_ROOT_PATH.length)
    : clean === PICKER_ROOT_PATH
      ? ""
      : clean;
  const parts = relative.split("/").filter(Boolean);
  const out: Array<{ label: string; path: string }> = [];
  let acc = PICKER_ROOT_PATH;
  for (const part of parts) {
    acc += `/${part}`;
    out.push({ label: part, path: acc });
  }
  return out;
}

function formatCompactBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

function spaceDisplayName(sp: SpaceInfo, personalTag: string): string {
  if (
    sp.isPersonal &&
    sp.name.trim().toLowerCase() !== "personal" &&
    sp.name.trim() !== "个人空间"
  ) {
    return `${sp.name} ${personalTag}`;
  }
  return sp.name;
}

export async function triggerDevicePick(
  bridge: HostBridge,
  nodeId: number | null,
  req: PortalPickRequest,
): Promise<PortalPickResult | null> {
  if (bridge.kind === "tauri" && bridge.pickNativeOsHandles && nodeId !== null) {
    const nativeRes = await bridge.pickNativeOsHandles({
      nodeId,
      pid: req.pid,
      kind: req.kind,
      intent: req.intent,
      multiple: req.multiple,
      suggestedName: req.suggestedName ?? null,
    });
    if (nativeRes.status === "granted") {
      return {
        kind: "deviceNative",
        handles: nativeRes.handles,
        mounts: nativeRes.mounts,
      };
    }
    if (nativeRes.status === "cancelled") {
      return null;
    }
    // status === "unsupported" (e.g. mobile Tauri or minimal Linux without zenity/kdialog):
    // fall through cleanly to the browser file picker below.
  }

  const targets = await pickBrowserTargets({
    intent: req.intent,
    kind: req.kind,
    multiple: req.multiple,
    writable: req.intent === "save" || req.writable,
    suggestedName: req.suggestedName,
  });
  if (!targets || targets.length === 0) return null;
  return { kind: "deviceWeb", targets };
}

export interface PortalPickerDialogProps {
  request: PortalPickRequest | null;
  bridge: HostBridge;
  nodeId: number | null;
  spaces: SpaceInfo[];
  messages: HostMessageDict;
  onResolve: (result: PortalPickResult | null) => void;
}

export function PortalPickerDialog(props: PortalPickerDialogProps) {
  const [sourceTab, setSourceTab] = createSignal<"space" | "device">("space");
  const [spaceHex, setSpaceHex] = createSignal("");
  const [currentPath, setCurrentPath] = createSignal<string>(PICKER_ROOT_PATH);
  const [entries, setEntries] = createSignal<SpacePickerEntryInfo[]>([]);
  const [selectedFilePath, setSelectedFilePath] = createSignal<string | null>(null);
  const [fileName, setFileName] = createSignal("untitled.txt");
  const [writable, setWritable] = createSignal(false);
  const [persistent, setPersistent] = createSignal(false);
  const [loading, setLoading] = createSignal(false);
  const [errorText, setErrorText] = createSignal<string | null>(null);

  const isSave = () => props.request?.intent === "save";
  const candidateSpaces = () => {
    if (!isSave()) return props.spaces;
    return props.spaces.filter(
      (s) => s.role === "Owner" || s.role === "Manager" || s.role === "Editor",
    );
  };

  const loadEntries = async (spHex: string, subpath: string) => {
    const nid = props.nodeId;
    if (nid === null || !spHex) return;
    setLoading(true);
    try {
      const res = await props.bridge.invoke<SpacePickerEntryInfo[]>(
        "portal_list_space_picker_entries",
        { nodeId: nid, spaceHex: spHex, subpath },
      );
      setEntries(res.result);
    } catch {
      setEntries([]);
    } finally {
      setLoading(false);
    }
  };

  createEffect(() => {
    const req = props.request;
    if (!req) return;
    setSourceTab(req.source === "device" ? "device" : "space");
    const availSpaces =
      req.intent === "save"
        ? props.spaces.filter(
            (s) => s.role === "Owner" || s.role === "Manager" || s.role === "Editor",
          )
        : props.spaces;
    const def = pickDefaultSpace(availSpaces, req.initialSpaceHex);
    const spHex = def?.spaceHex ?? "";
    setSpaceHex(spHex);
    setCurrentPath(PICKER_ROOT_PATH);
    setSelectedFilePath(null);
    setFileName(sanitizeSuggestedFileName(req.suggestedName));
    setWritable(req.intent === "save" ? true : req.writable);
    setPersistent(req.intent === "save" ? false : req.persistent);
    setErrorText(null);
    if (spHex) {
      void loadEntries(spHex, PICKER_ROOT_PATH);
    } else {
      setEntries([]);
    }
  });

  const activeSpace = () => props.spaces.find((s) => s.spaceHex === spaceHex()) ?? null;
  const canWriteInSpace = () => {
    const r = activeSpace()?.role;
    return r === "Owner" || r === "Manager" || r === "Editor";
  };

  const title = () => {
    const req = props.request;
    if (!req) return "";
    if (req.intent === "save") {
      return req.kind === "directory"
        ? `${props.messages.saveFolderFor} ${req.appName}`
        : props.messages.saveAsTitle;
    }
    return req.kind === "directory"
      ? `${props.messages.chooseFolderFor} ${req.appName}`
      : `${props.messages.chooseFileFor} ${req.appName}`;
  };

  const deviceActionLabel = () => {
    const req = props.request;
    if (!req) return props.messages.browseDeviceFiles;
    if (req.intent === "save") {
      return req.kind === "directory"
        ? props.messages.saveToDeviceFolder
        : props.messages.saveToDeviceFile;
    }
    return req.kind === "directory"
      ? props.messages.browseDeviceFolder
      : props.messages.browseDeviceFiles;
  };

  const canConfirm = () => {
    const req = props.request;
    if (!req || sourceTab() !== "space" || !spaceHex()) return false;
    if (req.intent === "save") {
      if (!canWriteInSpace()) return false;
      if (req.kind === "directory") return true;
      const trimmed = fileName().trim();
      return (
        trimmed.length > 0 &&
        trimmed !== "." &&
        trimmed !== ".." &&
        !trimmed.includes("/") &&
        !trimmed.includes("\\")
      );
    }
    if (req.kind === "directory") return true;
    return selectedFilePath() !== null;
  };

  const confirmSpaceSelection = () => {
    const req = props.request;
    if (!req) return;
    setErrorText(null);
    if (!spaceHex()) {
      setErrorText(props.messages.noWritableSpaceError);
      return;
    }
    if (req.intent === "save" && req.kind === "file") {
      const name = fileName().trim();
      if (!name || name === "." || name === ".." || name.includes("/") || name.includes("\\")) {
        setErrorText(props.messages.invalidFileNameError);
        return;
      }
      props.onResolve({
        kind: "spaceSave",
        spaceHex: spaceHex(),
        dirSubpath: currentPath(),
        fileName: name,
      });
      return;
    }
    const subpath = req.kind === "directory" ? currentPath() : (selectedFilePath() ?? PICKER_ROOT_PATH);
    props.onResolve({
      kind: "space",
      spaceHex: spaceHex(),
      subpath,
      resourceKind: req.kind,
      writable: (req.intent === "save" || writable()) && canWriteInSpace(),
      persistent: req.intent === "save" ? false : persistent(),
    });
  };

  const confirmLabel = () => {
    const req = props.request;
    if (!req) return props.messages.selectFile;
    if (req.intent === "save" && req.kind === "file") return props.messages.save;
    return req.kind === "directory"
      ? props.messages.selectThisFolder
      : props.messages.selectFile;
  };

  const breadcrumbs = createMemo(() => breadcrumbSegments(currentPath()));

  const allowDeviceSource = () => {
    const src = props.request?.source;
    return src === null || src === undefined || src === "device";
  };

  const allowSpaceSource = () => props.request?.source !== "device";

  const selectSpaceLocation = (nextHex: string) => {
    setErrorText(null);
    setSourceTab("space");
    if (spaceHex() === nextHex && currentPath() === PICKER_ROOT_PATH) {
      return;
    }
    setSpaceHex(nextHex);
    setCurrentPath(PICKER_ROOT_PATH);
    setSelectedFilePath(null);
    void loadEntries(nextHex, PICKER_ROOT_PATH);
  };

  const navigateToPath = (nextPath: string) => {
    setErrorText(null);
    setCurrentPath(nextPath);
    setSelectedFilePath(null);
    void loadEntries(spaceHex(), nextPath);
  };

  const footerSelectionHint = () => {
    const req = props.request;
    if (!req || sourceTab() !== "space") return "";
    const spaceName = activeSpace()?.name ?? "";
    if (!spaceName) return "";
    if (req.kind === "directory") {
      if (currentPath() === PICKER_ROOT_PATH) return spaceName;
      const rel = currentPath().startsWith(`${PICKER_ROOT_PATH}/`)
        ? currentPath().slice(PICKER_ROOT_PATH.length)
        : currentPath();
      return `${spaceName}${rel}`;
    }
    const sel = selectedFilePath();
    if (!sel) return "";
    const leaf = sel.split("/").filter(Boolean).pop() ?? sel;
    return leaf;
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      wide={true}
      flushBody={true}
      dismissible={true}
      onClose={() => props.onResolve(null)}
      closeLabel={props.messages.close}
      testId="portal-picker-dialog"
      title={title()}
      footer={
        <Show when={props.request}>
          {(req) => (
            <Show
              when={sourceTab() === "space" && isSave() && req().kind === "file"}
              fallback={
                <div class="flex items-center justify-between gap-3 w-full">
                  <div class="min-w-0 flex-1 hidden sm:block">
                    <Show
                      when={errorText()}
                      fallback={
                        <Show when={footerSelectionHint()}>
                          <span class="block truncate text-xs text-ui-muted">
                            {footerSelectionHint()}
                          </span>
                        </Show>
                      }
                    >
                      <span class="block truncate text-xs text-ui-error">{errorText()}</span>
                    </Show>
                  </div>
                  <div class="flex items-center justify-end gap-2 shrink-0 ml-auto">
                    <NsButton variant="outlined" size="md" onClick={() => props.onResolve(null)}>
                      {props.messages.cancel}
                    </NsButton>
                    <Show when={sourceTab() === "space"}>
                      <NsButton
                        variant="primary"
                        size="md"
                        disabled={!canConfirm()}
                        onClick={confirmSpaceSelection}
                      >
                        {confirmLabel()}
                      </NsButton>
                    </Show>
                  </div>
                </div>
              }
            >
              <div class="flex flex-col sm:flex-row sm:items-center gap-2.5 w-full">
                <div class="flex-1 min-w-0 flex flex-col gap-1">
                  <div class="relative flex items-center">
                    <FileText
                      size={14}
                      class="pointer-events-none absolute left-3 text-ui-muted"
                    />
                    <input
                      type="text"
                      autofocus
                      aria-label={props.messages.fileNameLabel}
                      placeholder={props.messages.fileNameLabel}
                      value={fileName()}
                      onInput={(e) => {
                        setFileName(e.currentTarget.value);
                        setErrorText(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && canConfirm()) {
                          e.preventDefault();
                          confirmSpaceSelection();
                        }
                      }}
                      class="w-full h-9 pl-8 pr-3 rounded-ui-control border text-[13px] font-medium transition-colors"
                      style={{
                        background: "var(--ui-surface-elevated)",
                        "border-color": errorText()
                          ? "var(--ui-error)"
                          : "var(--ui-outline-variant)",
                        color: "var(--ui-ink)",
                      }}
                    />
                  </div>
                  <Show when={errorText()}>
                    <p class="text-[11px] pl-1 text-ui-error">{errorText()}</p>
                  </Show>
                </div>
                <div class="flex items-center justify-end gap-2 shrink-0">
                  <NsButton variant="outlined" size="md" onClick={() => props.onResolve(null)}>
                    {props.messages.cancel}
                  </NsButton>
                  <NsButton
                    variant="primary"
                    size="md"
                    disabled={!canConfirm()}
                    onClick={confirmSpaceSelection}
                  >
                    {confirmLabel()}
                  </NsButton>
                </div>
              </div>
            </Show>
          )}
        </Show>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="flex flex-col sm:flex-row h-[360px] sm:h-[380px] min-h-0">
            {/* Desktop / Tablet Location Sidebar */}
            <aside
              class="hidden sm:flex sm:w-[208px] shrink-0 flex-col gap-4 border-r p-2.5 overflow-y-auto"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface-low)",
              }}
            >
              <Show when={allowSpaceSource()}>
                <div class="space-y-1">
                  <div class="px-2.5 pt-1 pb-0.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-ui-muted">
                    {props.messages.pickerSpacesHeading}
                  </div>
                  <Show
                    when={candidateSpaces().length > 0}
                    fallback={
                      <p class="px-2.5 py-2 text-xs text-ui-muted">
                        {props.messages.noWritableSpaceError}
                      </p>
                    }
                  >
                    <For each={candidateSpaces()}>
                      {(sp) => {
                        const active = () =>
                          sourceTab() === "space" && spaceHex() === sp.spaceHex;
                        return (
                          <button
                            type="button"
                            class={`w-full px-2.5 py-2 rounded-xl flex items-center gap-2.5 text-left text-[13px] transition-colors cursor-pointer ${
                              active()
                                ? "bg-ui-primary-container text-ui-on-primary-container font-medium"
                                : "text-ui-ink/85 hover:bg-ui-surface-high/70"
                            }`}
                            onClick={() => selectSpaceLocation(sp.spaceHex)}
                          >
                            <Show
                              when={sp.isPersonal}
                              fallback={<Users size={15} class="shrink-0 opacity-80" />}
                            >
                              <User size={15} class="shrink-0 opacity-80" />
                            </Show>
                            <span class="truncate">
                              {spaceDisplayName(sp, props.messages.personalTag)}
                            </span>
                          </button>
                        );
                      }}
                    </For>
                  </Show>
                </div>
              </Show>

              <Show when={allowDeviceSource()}>
                <div class="space-y-1">
                  <div class="px-2.5 pt-1 pb-0.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-ui-muted">
                    {props.messages.pickerDeviceHeading}
                  </div>
                  <button
                    type="button"
                    class={`w-full px-2.5 py-2 rounded-xl flex items-center gap-2.5 text-left text-[13px] transition-colors cursor-pointer ${
                      sourceTab() === "device"
                        ? "bg-ui-primary-container text-ui-on-primary-container font-medium"
                        : "text-ui-ink/85 hover:bg-ui-surface-high/70"
                    }`}
                    onClick={() => {
                      setErrorText(null);
                      setSourceTab("device");
                    }}
                  >
                    <HardDrive size={15} class="shrink-0 opacity-80" />
                    <span class="truncate">{props.messages.sourceDevice}</span>
                  </button>
                </div>
              </Show>
            </aside>

            {/* Mobile Location Chip Strip */}
            <div
              class="flex sm:hidden items-center gap-1.5 px-3 py-2 border-b overflow-x-auto shrink-0"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface-low)",
              }}
            >
              <Show when={allowSpaceSource()}>
                <For each={candidateSpaces()}>
                  {(sp) => {
                    const active = () =>
                      sourceTab() === "space" && spaceHex() === sp.spaceHex;
                    return (
                      <button
                        type="button"
                        class={`shrink-0 inline-flex items-center gap-1 h-7 px-2 rounded-lg border text-[12px] transition-colors cursor-pointer ${
                          active()
                            ? "border-transparent bg-ui-primary-container text-ui-on-primary-container font-medium"
                            : "border-ui-border bg-ui-surface-elevated text-ui-ink/85"
                        }`}
                        onClick={() => selectSpaceLocation(sp.spaceHex)}
                      >
                        <Show
                          when={sp.isPersonal}
                          fallback={<Users size={12} class="shrink-0 opacity-80" />}
                        >
                          <User size={12} class="shrink-0 opacity-80" />
                        </Show>
                        <span class="max-w-[120px] truncate">
                          {spaceDisplayName(sp, props.messages.personalTag)}
                        </span>
                      </button>
                    );
                  }}
                </For>
              </Show>
              <Show when={allowSpaceSource() && allowDeviceSource() && candidateSpaces().length > 0}>
                <span
                  aria-hidden="true"
                  class="h-3.5 w-px shrink-0"
                  style={{ background: "var(--ui-border)" }}
                />
              </Show>
              <Show when={allowDeviceSource()}>
                <button
                  type="button"
                  class={`shrink-0 inline-flex items-center gap-1 h-7 px-2 rounded-lg border text-[12px] transition-colors cursor-pointer ${
                    sourceTab() === "device"
                      ? "border-transparent bg-ui-primary-container text-ui-on-primary-container font-medium"
                      : "border-ui-border bg-ui-surface-elevated text-ui-ink/85"
                  }`}
                  onClick={() => {
                    setErrorText(null);
                    setSourceTab("device");
                  }}
                >
                  <HardDrive size={12} class="shrink-0 opacity-80" />
                  <span>{props.messages.sourceDevice}</span>
                </button>
              </Show>
            </div>

            {/* Main Right Explorer / Device Pane */}
            <div class="flex-1 min-w-0 flex flex-col min-h-0 bg-ui-surface-elevated">
              <Show when={sourceTab() === "device"}>
                <div class="flex-1 flex flex-col items-center justify-center gap-4 px-6 text-center">
                  <div
                    class="w-14 h-14 rounded-2xl flex items-center justify-center"
                    style={{
                      background: "var(--ui-primary-container)",
                      color: "var(--ui-on-primary-container)",
                    }}
                  >
                    <HardDrive size={24} strokeWidth={1.75} />
                  </div>
                  <NsButton
                    variant="primary"
                    size="md"
                    onClick={async () => {
                      setErrorText(null);
                      try {
                        const picked = await triggerDevicePick(
                          props.bridge,
                          props.nodeId,
                          req(),
                        );
                        if (picked) {
                          props.onResolve(picked);
                        }
                      } catch (err) {
                        setErrorText(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  >
                    <Show when={req().intent === "save"} fallback={<Upload size={15} />}>
                      <Download size={15} />
                    </Show>
                    <span>{deviceActionLabel()}</span>
                  </NsButton>
                  <Show when={errorText()}>
                    <p class="text-xs max-w-sm text-ui-error">{errorText()}</p>
                  </Show>
                </div>
              </Show>

              <Show when={sourceTab() === "space"}>
                {/* Interactive Breadcrumb Bar */}
                <div
                  class="h-11 shrink-0 px-3 flex items-center gap-1.5 border-b"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface)",
                  }}
                >
                  <NsIconButton
                    variant="ghost"
                    size="xs"
                    disabled={currentPath() === PICKER_ROOT_PATH}
                    aria-label={props.messages.parentFolderLabel}
                    title={props.messages.parentFolderLabel}
                    onClick={() => navigateToPath(parentPathOf(currentPath()))}
                  >
                    <ArrowUp size={14} />
                  </NsIconButton>

                  <nav class="flex items-center gap-1 min-w-0 flex-1 overflow-x-auto text-[13px]">
                    <button
                      type="button"
                      class={`shrink-0 px-1.5 py-0.5 rounded-md transition-colors cursor-pointer ${
                        breadcrumbs().length === 0
                          ? "font-medium text-ui-ink"
                          : "text-ui-muted hover:text-ui-ink hover:bg-ui-surface-high/60"
                      }`}
                      onClick={() => {
                        if (currentPath() !== PICKER_ROOT_PATH) navigateToPath(PICKER_ROOT_PATH);
                      }}
                    >
                      {activeSpace()?.name ?? props.messages.allFilesRoot}
                    </button>
                    <For each={breadcrumbs()}>
                      {(seg, idx) => {
                        const isLast = () => idx() === breadcrumbs().length - 1;
                        return (
                          <>
                            <ChevronRight size={13} class="shrink-0 text-ui-muted/55" />
                            <button
                              type="button"
                              class={`shrink-0 max-w-[160px] truncate px-1.5 py-0.5 rounded-md transition-colors cursor-pointer ${
                                isLast()
                                  ? "font-medium text-ui-ink"
                                  : "text-ui-muted hover:text-ui-ink hover:bg-ui-surface-high/60"
                              }`}
                              onClick={() => {
                                if (!isLast()) navigateToPath(seg.path);
                              }}
                            >
                              {seg.label}
                            </button>
                          </>
                        );
                      }}
                    </For>
                  </nav>
                </div>

                {/* Scrollable Directory Entries */}
                <div class="flex-1 min-h-0 overflow-y-auto p-2">
                  <Show
                    when={!loading()}
                    fallback={
                      <div class="h-full flex items-center justify-center text-xs text-ui-muted">
                        {props.messages.loadingEntries}
                      </div>
                    }
                  >
                    <Show
                      when={entries().length > 0}
                      fallback={
                        <div class="h-full flex flex-col items-center justify-center gap-2.5 px-6 text-center">
                          <div
                            class="w-11 h-11 rounded-2xl flex items-center justify-center text-ui-muted"
                            style={{ background: "var(--ui-surface-container)" }}
                          >
                            <FolderOpen size={20} strokeWidth={1.75} />
                          </div>
                          <p class="text-[13px] font-medium text-ui-muted">
                            {props.messages.folderEmpty}
                          </p>
                        </div>
                      }
                    >
                      <div class="space-y-0.5">
                        <For each={entries()}>
                          {(entry) => {
                            const selected = () =>
                              isSave()
                                ? !entry.isDir && fileName().trim() === entry.name
                                : selectedFilePath() === entry.path;
                            return (
                              <button
                                type="button"
                                class={`w-full px-2.5 py-2 rounded-xl flex items-center gap-2.5 text-left text-[13px] transition-colors cursor-pointer ${
                                  selected()
                                    ? "bg-ui-primary-container text-ui-on-primary-container font-medium"
                                    : "text-ui-ink hover:bg-ui-surface-high/65"
                                }`}
                                onClick={() => {
                                  if (entry.isDir) {
                                    navigateToPath(entry.path);
                                  } else if (req().kind === "file") {
                                    if (isSave()) {
                                      setFileName(entry.name);
                                      setErrorText(null);
                                    } else {
                                      setSelectedFilePath(entry.path);
                                      setErrorText(null);
                                    }
                                  }
                                }}
                                onDblClick={() => {
                                  if (!isSave() && !entry.isDir && req().kind === "file") {
                                    setSelectedFilePath(entry.path);
                                    confirmSpaceSelection();
                                  }
                                }}
                              >
                                <span class="shrink-0 flex items-center justify-center">
                                  <FileTypeIcon
                                    name={entry.name}
                                    isDir={entry.isDir}
                                    size={20}
                                  />
                                </span>
                                <span class="truncate flex-1">{entry.name}</span>
                                <Show
                                  when={entry.isDir}
                                  fallback={
                                    <span class="shrink-0 text-[11px] tabular-nums opacity-65">
                                      {formatCompactBytes(entry.size)}
                                    </span>
                                  }
                                >
                                  <ChevronRight size={14} class="shrink-0 opacity-45" />
                                </Show>
                              </button>
                            );
                          }}
                        </For>
                      </div>
                    </Show>
                  </Show>
                </div>

                {/* Open-Mode Permission Options */}
                <Show when={!isSave()}>
                  <div
                    class="px-3.5 py-2 border-t flex flex-wrap items-center gap-4 text-xs text-ui-muted shrink-0"
                    style={{
                      "border-color": "var(--ui-border)",
                      background: "var(--ui-surface-low)",
                    }}
                  >
                    <label class="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        class="accent-[var(--ui-primary)]"
                        checked={writable() && canWriteInSpace()}
                        disabled={!canWriteInSpace()}
                        onChange={(e) => setWritable(e.currentTarget.checked)}
                      />
                      <span>
                        {canWriteInSpace()
                          ? props.messages.allowEditing
                          : props.messages.readOnlyInSpace}
                      </span>
                    </label>
                    <label class="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        class="accent-[var(--ui-primary)]"
                        checked={persistent()}
                        onChange={(e) => setPersistent(e.currentTarget.checked)}
                      />
                      <span>{props.messages.rememberAcrossRestarts}</span>
                    </label>
                  </div>
                </Show>
              </Show>
            </div>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface OpenWithDialogProps {
  resolution: OpenResolutionInfo | null;
  locale?: "en" | "zh";
  messages: HostMessageDict;
  onResolve: (choice: OpenWithChoice | null) => void;
}

export function OpenWithDialog(props: OpenWithDialogProps) {
  const [selectedIdx, setSelectedIdx] = createSignal(0);
  const [scope, setScope] = createSignal<"space" | "global">("space");

  createEffect(() => {
    if (props.resolution) {
      setSelectedIdx(0);
      setScope("space");
    }
  });

  const commit = (always: boolean) => {
    const res = props.resolution;
    if (!res) return;
    const cand = res.candidates[selectedIdx()] ?? res.candidates[0];
    if (!cand) {
      props.onResolve(null);
      return;
    }
    props.onResolve({
      appId: cand.appId,
      sourceSpaceHex: cand.sourceSpaceHex,
      saveBinding: always
        ? {
            scope: scope(),
            matchKind: res.extension ? "extension" : "mimeExact",
          }
        : null,
    });
  };

  return (
    <TopLayerDialog
      open={props.resolution !== null}
      dismissible={true}
      onClose={() => props.onResolve(null)}
      closeLabel={props.messages.close}
      testId="open-with-dialog"
      title={props.messages.openWithTitle}
      subtitle={props.resolution?.fileName}
      footer={
        <>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => props.onResolve(null)}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-primary-container)",
              color: "var(--ui-on-primary-container)",
            }}
            onClick={() => commit(false)}
          >
            {props.messages.justOnce}
          </button>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => commit(true)}
          >
            {props.messages.always}
          </button>
        </>
      }
    >
      <Show when={props.resolution}>
        {(res) => (
          <div class="space-y-4">
            <div class="space-y-2">
              <For each={res().candidates}>
                {(cand, idx) => (
                  <label
                    class="flex items-center gap-3 rounded-xl border p-3 cursor-pointer"
                    style={{
                      background:
                        selectedIdx() === idx()
                          ? "var(--ui-primary-container)"
                          : "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                    }}
                  >
                    <input
                      type="radio"
                      name="open-with-candidate"
                      checked={selectedIdx() === idx()}
                      onChange={() => setSelectedIdx(idx())}
                    />
                    <div class="min-w-0 flex-1">
                      <div class="text-sm font-semibold truncate">
                        {(props.locale === "zh" ? cand.name.zh || cand.name.en : cand.name.en || cand.name.zh) ||
                          Object.values(cand.name)[0] ||
                          cand.appId}
                      </div>
                      <div class="host-mono text-xs truncate" style={{ color: "var(--ui-muted)" }}>
                        {cand.appId}
                      </div>
                    </div>
                    <Show when={!cand.sourceSpaceHex}>
                      <span class="text-xs" style={{ color: "var(--ui-muted)" }}>
                        {props.messages.installedBadge}
                      </span>
                    </Show>
                  </label>
                )}
              </For>
            </div>
            <div class="flex gap-2">
              <button
                type="button"
                class="px-3 h-8 rounded-lg text-xs border cursor-pointer"
                style={{
                  background:
                    scope() === "space" ? "var(--ui-primary-container)" : "var(--ui-surface)",
                  "border-color": "var(--ui-border)",
                }}
                onClick={() => setScope("space")}
              >
                {props.messages.thisSpace}
              </button>
              <button
                type="button"
                class="px-3 h-8 rounded-lg text-xs border cursor-pointer"
                style={{
                  background:
                    scope() === "global" ? "var(--ui-primary-container)" : "var(--ui-surface)",
                  "border-color": "var(--ui-border)",
                }}
                onClick={() => setScope("global")}
              >
                {props.messages.allSpaces}
              </button>
            </div>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}
