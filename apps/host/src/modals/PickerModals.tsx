import { createEffect, createSignal, For, Show } from "solid-js";
import { ArrowUp, File as FileIcon, Folder, Upload } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  HostBridge,
  OpenResolutionInfo,
  SpaceInfo,
  SpacePickerEntryInfo,
} from "../transport/types.ts";
import type {
  OpenWithChoice,
  PortalPickRequest,
  PortalPickResult,
  SaveAsRequest,
  SaveAsResult,
} from "./modalTypes.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function pickDefaultSpace(spaces: SpaceInfo[], initialSpaceHex?: string | null): SpaceInfo | null {
  if (initialSpaceHex) {
    const exact = spaces.find((s) => s.spaceHex.toLowerCase() === initialSpaceHex.toLowerCase());
    if (exact) return exact;
  }
  return spaces.find((s) => !s.isPersonal) ?? spaces[0] ?? null;
}

function parentPathOf(subpath: string): string {
  const clean = subpath.replace(/\/+$/, "");
  if (!clean || clean === "/") return "/";
  const idx = clean.lastIndexOf("/");
  return idx <= 0 ? "/" : clean.slice(0, idx);
}

export async function triggerBrowserDeviceFilePick(
  multiple: boolean,
): Promise<Array<{ name: string; bytes: Uint8Array }> | null> {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = multiple;
    input.style.position = "fixed";
    input.style.opacity = "0";
    input.style.pointerEvents = "none";
    let settled = false;
    const finish = (val: Array<{ name: string; bytes: Uint8Array }> | null) => {
      if (settled) return;
      settled = true;
      input.remove();
      resolve(val);
    };
    input.addEventListener("change", () => {
      void (async () => {
        const files = Array.from(input.files ?? []);
        if (files.length === 0) {
          finish(null);
          return;
        }
        const out: Array<{ name: string; bytes: Uint8Array }> = [];
        for (const f of files) {
          out.push({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) });
        }
        finish(out);
      })();
    });
    input.addEventListener("cancel", () => finish(null));
    document.body.appendChild(input);
    input.click();
  });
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
  const [currentPath, setCurrentPath] = createSignal("/");
  const [entries, setEntries] = createSignal<SpacePickerEntryInfo[]>([]);
  const [selectedFilePath, setSelectedFilePath] = createSignal<string | null>(null);
  const [writable, setWritable] = createSignal(false);
  const [persistent, setPersistent] = createSignal(false);
  const [loading, setLoading] = createSignal(false);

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
    const def = pickDefaultSpace(props.spaces, req.initialSpaceHex);
    const spHex = def?.spaceHex ?? "";
    setSpaceHex(spHex);
    setCurrentPath("/");
    setSelectedFilePath(null);
    setWritable(req.writable);
    setPersistent(req.persistent);
    if (spHex) {
      void loadEntries(spHex, "/");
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
    return req.kind === "directory"
      ? `${props.messages.chooseFolderFor} ${req.appName}`
      : `${props.messages.chooseFileFor} ${req.appName}`;
  };

  const canConfirm = () => {
    const req = props.request;
    if (!req || sourceTab() !== "space" || !spaceHex()) return false;
    if (req.kind === "directory") return true;
    return selectedFilePath() !== null;
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      wide={true}
      dismissible={true}
      onClose={() => props.onResolve(null)}
      closeLabel={props.messages.close}
      testId="portal-picker-dialog"
      title={title()}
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
          <Show when={sourceTab() === "space"}>
            <button
              type="button"
              disabled={!canConfirm()}
              class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={() => {
                const req = props.request;
                if (!req) return;
                const subpath =
                  req.kind === "directory" ? currentPath() : (selectedFilePath() ?? "/");
                props.onResolve({
                  kind: "space",
                  spaceHex: spaceHex(),
                  subpath,
                  resourceKind: req.kind,
                  writable: writable() && canWriteInSpace(),
                  persistent: persistent(),
                });
              }}
            >
              {props.request?.kind === "directory"
                ? props.messages.selectThisFolder
                : props.messages.selectFile}
            </button>
          </Show>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-4">
            <Show when={req().kind === "file" && req().source !== "space"}>
              <div class="flex gap-2">
                <button
                  type="button"
                  class="px-3.5 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                  style={{
                    background:
                      sourceTab() === "space" ? "var(--ui-primary-container)" : "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                  }}
                  onClick={() => setSourceTab("space")}
                >
                  {props.messages.sourceSpace}
                </button>
                <button
                  type="button"
                  class="px-3.5 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                  style={{
                    background:
                      sourceTab() === "device" ? "var(--ui-primary-container)" : "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                  }}
                  onClick={() => setSourceTab("device")}
                >
                  {props.messages.sourceDevice}
                </button>
              </div>
            </Show>

            <Show when={sourceTab() === "device"}>
              <div class="py-8 flex justify-center">
                <button
                  type="button"
                  class="inline-flex items-center gap-2 px-4 h-10 rounded-xl text-sm font-semibold cursor-pointer"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  onClick={async () => {
                    const files = await triggerBrowserDeviceFilePick(req().multiple);
                    if (files && files.length > 0) {
                      props.onResolve({ kind: "device", files });
                    }
                  }}
                >
                  <Upload size={16} />
                  <span>{props.messages.browseDeviceFiles}</span>
                </button>
              </div>
            </Show>

            <Show when={sourceTab() === "space"}>
              <Show when={props.spaces.length > 1}>
                <label class="block space-y-1">
                  <span class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.sourceSpace}
                  </span>
                  <select
                    aria-label={props.messages.sourceSpace}
                    value={spaceHex()}
                    onChange={(e) => {
                      const nextHex = e.currentTarget.value;
                      setSpaceHex(nextHex);
                      setCurrentPath("/");
                      setSelectedFilePath(null);
                      void loadEntries(nextHex, "/");
                    }}
                    class="w-full h-9 px-3 rounded-xl border text-sm"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                  >
                    <For each={props.spaces}>
                      {(sp) => (
                        <option value={sp.spaceHex}>
                          {sp.name}
                          {sp.isPersonal &&
                          sp.name.trim().toLowerCase() !== "personal" &&
                          sp.name.trim() !== "个人空间"
                            ? ` ${props.messages.personalTag}`
                            : ""}
                        </option>
                      )}
                    </For>
                  </select>
                </label>
              </Show>

              <div
                class="flex items-center gap-2 px-3 py-2 rounded-xl border text-xs"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <button
                  type="button"
                  disabled={currentPath() === "/"}
                  class="w-7 h-7 rounded-lg inline-flex items-center justify-center border cursor-pointer disabled:opacity-40"
                  style={{
                    "border-color": "var(--ui-border)",
                    background: "var(--ui-surface)",
                  }}
                  onClick={() => {
                    const up = parentPathOf(currentPath());
                    setCurrentPath(up);
                    setSelectedFilePath(null);
                    void loadEntries(spaceHex(), up);
                  }}
                >
                  <ArrowUp size={14} />
                </button>
                <span class="host-mono truncate">
                  {currentPath() === "/" ? props.messages.allFilesRoot : currentPath()}
                </span>
              </div>

              <div
                class="rounded-xl border divide-y max-h-60 overflow-y-auto"
                style={{
                  "border-color": "var(--ui-border)",
                  background: "var(--ui-surface-low)",
                }}
              >
                <Show
                  when={!loading() && entries().length > 0}
                  fallback={
                    <div class="p-6 text-center text-sm" style={{ color: "var(--ui-muted)" }}>
                      {props.messages.folderEmpty}
                    </div>
                  }
                >
                  <For each={entries()}>
                    {(entry) => {
                      const selected = () => selectedFilePath() === entry.path;
                      return (
                        <button
                          type="button"
                          class="w-full px-3.5 py-2.5 flex items-center gap-2.5 text-left text-sm cursor-pointer"
                          style={{
                            background: selected() ? "var(--ui-primary-container)" : "transparent",
                            color: "var(--ui-ink)",
                          }}
                          onClick={() => {
                            if (entry.isDir) {
                              setCurrentPath(entry.path);
                              setSelectedFilePath(null);
                              void loadEntries(spaceHex(), entry.path);
                            } else if (req().kind === "file") {
                              setSelectedFilePath(entry.path);
                            }
                          }}
                        >
                          <Show
                            when={entry.isDir}
                            fallback={<FileIcon size={16} style={{ color: "var(--ui-muted)" }} />}
                          >
                            <Folder size={16} style={{ color: "var(--ui-primary)" }} />
                          </Show>
                          <span class="truncate">{entry.name}</span>
                        </button>
                      );
                    }}
                  </For>
                </Show>
              </div>

              <div class="flex flex-wrap gap-4 pt-1 text-xs">
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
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
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={persistent()}
                    onChange={(e) => setPersistent(e.currentTarget.checked)}
                  />
                  <span>{props.messages.rememberAcrossRestarts}</span>
                </label>
              </div>
            </Show>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface OpenWithDialogProps {
  resolution: OpenResolutionInfo | null;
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
                        {cand.name.en || Object.values(cand.name)[0] || cand.appId}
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

export interface SaveAsDialogProps {
  request: SaveAsRequest | null;
  spaces: SpaceInfo[];
  messages: HostMessageDict;
  onResolve: (result: SaveAsResult | null) => void;
}

export function SaveAsDialog(props: SaveAsDialogProps) {
  const [spaceHex, setSpaceHex] = createSignal("");
  const [dirSubpath, setDirSubpath] = createSignal("/");
  const [fileName, setFileName] = createSignal("untitled.txt");
  const [errorText, setErrorText] = createSignal<string | null>(null);

  const writableSpaces = () =>
    props.spaces.filter(
      (s) => s.role === "Owner" || s.role === "Manager" || s.role === "Editor",
    );

  createEffect(() => {
    const req = props.request;
    if (!req) return;
    const def = pickDefaultSpace(writableSpaces(), req.initialSpaceHex);
    setSpaceHex(def?.spaceHex ?? "");
    setDirSubpath("/");
    setFileName(req.suggestedName?.trim() || "untitled.txt");
    setErrorText(null);
  });

  const handleSubmit = (ev: Event) => {
    ev.preventDefault();
    const dir = dirSubpath().trim();
    const name = fileName().trim();
    if (!dir.startsWith("/") || dir.includes("..") || dir.includes("\\")) {
      setErrorText("Folder must start with / and cannot contain '..' or '\\'.");
      return;
    }
    if (!name || name === "." || name === ".." || name.includes("/") || name.includes("\\")) {
      setErrorText("Enter a valid file name without path separators.");
      return;
    }
    if (!spaceHex()) {
      setErrorText("No writable Space available.");
      return;
    }
    props.onResolve({ spaceHex: spaceHex(), dirSubpath: dir, fileName: name });
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={true}
      onClose={() => props.onResolve(null)}
      closeLabel={props.messages.close}
      testId="save-as-dialog"
      title={props.messages.saveAsTitle}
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
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={(e) => handleSubmit(e)}
          >
            {props.messages.save}
          </button>
        </>
      }
    >
      <form id="save-as-form" class="space-y-3.5" onSubmit={handleSubmit}>
        <Show when={writableSpaces().length > 1}>
          <label class="block space-y-1">
            <span class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
              {props.messages.sourceSpace}
            </span>
            <select
              aria-label={props.messages.sourceSpace}
              value={spaceHex()}
              onChange={(e) => setSpaceHex(e.currentTarget.value)}
              class="w-full h-10 px-3 rounded-xl border text-sm"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
                color: "var(--ui-ink)",
              }}
            >
              <For each={writableSpaces()}>
                {(sp) => (
                  <option value={sp.spaceHex}>
                    {sp.name}
                    {sp.isPersonal &&
                    sp.name.trim().toLowerCase() !== "personal" &&
                    sp.name.trim() !== "个人空间"
                      ? ` ${props.messages.personalTag}`
                      : ""}
                  </option>
                )}
              </For>
            </select>
          </label>
        </Show>

        <label class="block space-y-1">
          <span class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
            {props.messages.spaceFolderLabel}
          </span>
          <input
            type="text"
            aria-label={props.messages.spaceFolderLabel}
            value={dirSubpath()}
            onInput={(e) => setDirSubpath(e.currentTarget.value)}
            class="w-full h-10 px-3.5 rounded-xl border text-sm host-mono"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
            }}
          />
        </label>

        <label class="block space-y-1">
          <span class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
            {props.messages.fileNameLabel}
          </span>
          <input
            type="text"
            autofocus
            aria-label={props.messages.fileNameLabel}
            value={fileName()}
            onInput={(e) => setFileName(e.currentTarget.value)}
            class="w-full h-10 px-3.5 rounded-xl border text-sm"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
            }}
          />
        </label>

        <Show when={errorText()}>
          <p class="text-xs" style={{ color: "var(--ui-error)" }}>
            {errorText()}
          </p>
        </Show>
      </form>
    </TopLayerDialog>
  );
}
