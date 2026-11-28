import { createEffect, createMemo, createSignal, For, Show } from "solid-js";
import type { VfsMountInfo } from "@spacekernel/sdk";
import {
  Dialog,
  FolderIcon,
  FolderPlusIcon,
  LockIcon,
  NsButton,
  PlusIcon,
  RefreshCwIcon,
  StarIcon,
  TrashIcon,
  XIcon,
} from "@spacekernel/ui";
import {
  buildScratchDirPath,
  normalizeSpaceSubpath,
} from "../config/workspaceStore";
import type {
  AgentWorkspace,
  RuntimeMode,
  WorkspaceFolderRef,
} from "../domain/types";
import type { AgentMessages } from "../locales";
import { generateUuid } from "../utils/id";

export interface AvailableSpaceOption {
  spaceHex: string;
  name: string;
  canWrite: boolean;
  isPersonal?: boolean;
}

export type WorkspaceModalState =
  | { open: false }
  | { open: true; mode: "create" }
  | { open: true; mode: "edit"; workspace: AgentWorkspace }
  | {
      open: true;
      mode: "promote";
      threadId: string;
      suggestedName: string;
      scratchDir: string | null;
    };

export interface WorkspaceModalSubmitPayload {
  name: string;
  folders: WorkspaceFolderRef[];
  primaryFolderId?: string;
  defaultRuntimeMode?: RuntimeMode | null;
}

export function WorkspaceModal(props: {
  state: WorkspaceModalState;
  availableSpaces: AvailableSpaceOption[];
  liveMounts: VfsMountInfo[];
  hasScratchMount: boolean;
  t: () => AgentMessages;
  onClose: () => void;
  onMountSpaceFolder: (opts: {
    spaceHex: string;
    spaceName: string;
    spaceSubpath: string;
    writable: boolean;
    existingMountPoints: string[];
  }) => Promise<WorkspaceFolderRef | null>;
  onRemountSpaceFolder: (
    folder: Extract<WorkspaceFolderRef, { kind: "space" }>,
  ) => Promise<boolean>;
  onSubmit: (payload: WorkspaceModalSubmitPayload) => Promise<void>;
  onDelete?: (workspaceId: string) => Promise<void>;
}) {
  const [name, setName] = createSignal("");
  const [folders, setFolders] = createSignal<WorkspaceFolderRef[]>([]);
  const [primaryFolderId, setPrimaryFolderId] = createSignal<string | undefined>(undefined);
  const [defaultRuntimeMode, setDefaultRuntimeMode] = createSignal<RuntimeMode | "">("");

  const [selectedSpaceHex, setSelectedSpaceHex] = createSignal("");
  const [subpathInput, setSubpathInput] = createSignal("/");
  const [writableChoice, setWritableChoice] = createSignal(true);
  const [mounting, setMounting] = createSignal(false);
  const [saving, setSaving] = createSignal(false);
  const [localError, setLocalError] = createSignal<string | null>(null);

  const nonPersonalOrAllSpaces = createMemo(() => {
    const spaces = props.availableSpaces;
    const nonPersonal = spaces.filter((s) => !s.isPersonal);
    return nonPersonal.length > 0 ? nonPersonal : spaces;
  });

  createEffect(() => {
    const st = props.state;
    if (!st.open) return;
    setLocalError(null);
    setSubpathInput("/");
    const defaultSpace = nonPersonalOrAllSpaces()[0];
    setSelectedSpaceHex(defaultSpace?.spaceHex ?? "");
    setWritableChoice(defaultSpace ? defaultSpace.canWrite : true);

    if (st.mode === "edit") {
      setName(st.workspace.name);
      const copy = st.workspace.folders.map((f) => ({ ...f }));
      setFolders(copy);
      setPrimaryFolderId(st.workspace.primaryFolderId ?? copy[0]?.id);
      setDefaultRuntimeMode(st.workspace.defaultPolicy?.runtimeMode ?? "");
    } else if (st.mode === "promote") {
      setName(st.suggestedName);
      const initial: WorkspaceFolderRef[] = st.scratchDir
        ? [
            {
              kind: "scratch",
              id: `fld_${generateUuid()}`,
              label: st.suggestedName || props.t().scratchWorkspaceName,
              scratchPath: st.scratchDir,
            },
          ]
        : [];
      setFolders(initial);
      setPrimaryFolderId(initial[0]?.id);
      setDefaultRuntimeMode("");
    } else {
      setName("");
      setFolders([]);
      setPrimaryFolderId(undefined);
      setDefaultRuntimeMode("");
    }
  });

  const selectedSpace = createMemo(
    () =>
      nonPersonalOrAllSpaces().find((s) => s.spaceHex === selectedSpaceHex()) ?? null,
  );

  const isFolderMounted = (folder: WorkspaceFolderRef): boolean => {
    if (folder.kind === "scratch") return props.hasScratchMount;
    return props.liveMounts.some(
      (m) =>
        m.mountPoint === folder.mountPoint ||
        m.source === `space:${folder.spaceHex}:${normalizeSpaceSubpath(folder.spaceSubpath)}`,
    );
  };

  const handleAddSpaceFolder = async () => {
    const sp = selectedSpace();
    if (!sp || mounting()) return;
    setLocalError(null);
    setMounting(true);
    try {
      const existingMps = folders()
        .filter((f): f is Extract<WorkspaceFolderRef, { kind: "space" }> => f.kind === "space")
        .map((f) => f.mountPoint);
      const created = await props.onMountSpaceFolder({
        spaceHex: sp.spaceHex,
        spaceName: sp.name,
        spaceSubpath: normalizeSpaceSubpath(subpathInput()),
        writable: sp.canWrite && writableChoice(),
        existingMountPoints: existingMps,
      });
      if (!created) return;
      setFolders((prev) => {
        const key = created.kind === "space" ? created.mountPoint : created.scratchPath;
        if (
          prev.some(
            (f) => (f.kind === "space" ? f.mountPoint : f.scratchPath) === key,
          )
        ) {
          return prev;
        }
        const next = [...prev, created];
        if (!primaryFolderId()) setPrimaryFolderId(created.id);
        return next;
      });
      if (!name().trim()) {
        setName(created.label);
      }
      setSubpathInput("/");
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    } finally {
      setMounting(false);
    }
  };

  const handleAddScratchFolder = () => {
    const label = name().trim() || props.t().scratchWorkspaceName;
    const scratchBase: "data" | "var" = props.liveMounts.some(
      (m) => m.mountPoint === "/data" && m.writable,
    )
      ? "data"
      : "var";
    const ref: WorkspaceFolderRef = {
      kind: "scratch",
      id: `fld_${generateUuid()}`,
      label,
      scratchPath: buildScratchDirPath(
        `ws_${generateUuid().slice(0, 8)}`,
        Date.now(),
        scratchBase,
      ),
    };
    setFolders((prev) => {
      const next = [...prev, ref];
      if (!primaryFolderId()) setPrimaryFolderId(ref.id);
      return next;
    });
  };

  const handleRemoveFolder = (id: string) => {
    setFolders((prev) => {
      const next = prev.filter((f) => f.id !== id);
      if (primaryFolderId() === id) {
        setPrimaryFolderId(next[0]?.id);
      }
      return next;
    });
  };

  const handleSubmit = async (ev?: Event) => {
    ev?.preventDefault();
    const cleanName = name().trim();
    if (!cleanName || saving()) return;
    setSaving(true);
    setLocalError(null);
    try {
      const modeVal = defaultRuntimeMode();
      await props.onSubmit({
        name: cleanName,
        folders: folders(),
        primaryFolderId: primaryFolderId() ?? folders()[0]?.id,
        defaultRuntimeMode: modeVal === "" ? null : modeVal,
      });
      props.onClose();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const modalTitle = () => {
    const st = props.state;
    if (!st.open) return "";
    if (st.mode === "edit") return props.t().editWorkspaceAction;
    if (st.mode === "promote") return props.t().workspacePromoteTitle;
    return props.t().newWorkspaceAction;
  };

  return (
    <Dialog.Root
      open={props.state.open}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay class="fixed inset-0 z-[80] bg-black/50 backdrop-blur-[2px]" />
        <Dialog.Content
          class="fixed top-1/2 left-1/2 z-[85] flex max-h-[min(86dvh,640px)] w-[min(520px,calc(100vw-24px))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[16px] border border-ag-rim-strong bg-ag-floating text-ui-ink shadow-[var(--ag-shadow-lg)] outline-none"
          data-testid="agent-workspace-modal"
        >
          <div class="flex items-center justify-between gap-2 border-b border-ag-rim px-4 py-3">
            <div class="flex min-w-0 items-center gap-2">
              <span class="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-ui-primary-container text-ui-on-primary-container">
                <FolderPlusIcon size={15} />
              </span>
              <Dialog.Title class="m-0 truncate text-[0.9375rem] font-semibold text-ui-ink">
                {modalTitle()}
              </Dialog.Title>
            </div>
            <button
              type="button"
              class="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted transition hover:bg-ui-ink/[0.08] hover:text-ui-ink"
              aria-label={props.t().cancelAction}
              onClick={props.onClose}
            >
              <XIcon size={14} />
            </button>
          </div>

          <div class="flex min-h-0 flex-1 flex-col overflow-y-auto">
            <div class="flex flex-col gap-4 px-4 py-3.5">
              <Show when={props.state.open && props.state.mode === "promote"}>
                <p class="m-0 rounded-lg border border-ui-primary/25 bg-ui-primary/8 px-3 py-2 text-[0.75rem] leading-[1.45] text-ui-ink">
                  {props.t().workspacePromoteHint}
                </p>
              </Show>

              <div class="flex flex-col gap-1.5">
                <label class="text-[0.75rem] font-semibold text-ui-ink">
                  {props.t().workspaceNameLabel}
                </label>
                <input
                  type="text"
                  data-testid="workspace-name-input"
                  class="h-9 rounded-lg border border-ag-rim-strong bg-ag-card px-3 font-[inherit] text-[0.8125rem] text-ui-ink outline-none transition focus:border-ui-primary"
                  placeholder={props.t().workspaceNamePlaceholder}
                  value={name()}
                  onInput={(ev) => setName(ev.currentTarget.value)}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter") {
                      ev.preventDefault();
                      void handleSubmit();
                    }
                  }}
                />
              </div>

              <div class="flex flex-col gap-1.5">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-[0.75rem] font-semibold text-ui-ink">
                    {props.t().workspaceFoldersLabel}
                  </span>
                  <Show when={props.hasScratchMount}>
                    <button
                      type="button"
                      class="inline-flex h-6 cursor-pointer items-center gap-1 rounded-md border border-ag-rim bg-ag-card px-2 font-[inherit] text-[0.6875rem] font-medium text-ui-muted transition hover:border-ag-rim-strong hover:text-ui-ink"
                      data-testid="workspace-add-scratch-btn"
                      onClick={handleAddScratchFolder}
                    >
                      <PlusIcon size={11} />
                      <span>{props.t().workspaceAddScratchAction}</span>
                    </button>
                  </Show>
                </div>

                <Show
                  when={folders().length > 0}
                  fallback={
                    <div class="rounded-lg border border-dashed border-ag-rim-strong/80 bg-ag-card/55 px-3 py-3 text-[0.75rem] leading-[1.45] text-ui-muted">
                      {props.t().workspaceFoldersEmpty}
                    </div>
                  }
                >
                  <div class="flex flex-col gap-1.5" data-testid="workspace-folders-list">
                    <For each={folders()}>
                      {(folder) => {
                        const isPrimary = () =>
                          (primaryFolderId() ?? folders()[0]?.id) === folder.id;
                        const mounted = () => isFolderMounted(folder);
                        const displayPath =
                          folder.kind === "space"
                            ? folder.mountPoint
                            : folder.scratchPath;
                        return (
                          <div class="flex items-center gap-2 rounded-lg border border-ag-rim bg-ag-card px-2.5 py-2">
                            <button
                              type="button"
                              class={`inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent transition ${
                                isPrimary()
                                  ? "text-ui-primary"
                                  : "text-ui-muted/55 hover:bg-ui-ink/[0.06] hover:text-ui-ink"
                              }`}
                              title={props.t().workspaceSetPrimaryTooltip}
                              onClick={() => setPrimaryFolderId(folder.id)}
                            >
                              <StarIcon
                                size={13}
                                fill={isPrimary() ? "currentColor" : "none"}
                              />
                            </button>
                            <FolderIcon size={14} class="shrink-0 text-ui-muted" />
                            <div class="min-w-0 flex-1">
                              <div class="flex items-center gap-1.5">
                                <span class="truncate text-[0.7813rem] font-medium text-ui-ink">
                                  {folder.label}
                                </span>
                                <Show when={isPrimary()}>
                                  <span class="rounded bg-ui-primary/14 px-1.5 py-px text-[0.625rem] font-semibold text-ui-primary">
                                    {props.t().workspacePrimaryBadge}
                                  </span>
                                </Show>
                                <span
                                  class={`rounded px-1.5 py-px font-mono text-[0.625rem] font-semibold ${
                                    folder.kind === "scratch" || folder.writable
                                      ? "bg-ui-success/14 text-ui-success"
                                      : "bg-ui-ink/[0.08] text-ui-muted"
                                  }`}
                                >
                                  {folder.kind === "scratch" || folder.writable
                                    ? props.t().readWriteTag
                                    : props.t().readOnlyTag}
                                </span>
                              </div>
                              <div class="flex items-center gap-1.5 truncate font-mono text-[0.6875rem] text-ui-muted">
                                <span class="truncate">{displayPath}</span>
                                <Show when={!mounted() && folder.kind === "space"}>
                                  <span class="shrink-0 font-sans text-[0.6563rem] font-medium text-amber-600 dark:text-amber-400">
                                    · {props.t().workspaceMissingBadge}
                                  </span>
                                </Show>
                              </div>
                            </div>
                            <Show when={!mounted() && folder.kind === "space"}>
                              <button
                                type="button"
                                class="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/12 px-2 font-[inherit] text-[0.6875rem] font-semibold text-amber-700 transition hover:bg-amber-500/20 dark:text-amber-300"
                                onClick={() => {
                                  if (folder.kind === "space") {
                                    void props.onRemountSpaceFolder(folder);
                                  }
                                }}
                              >
                                <RefreshCwIcon size={11} />
                                <span>{props.t().workspaceRemountAction}</span>
                              </button>
                            </Show>
                            <button
                              type="button"
                              class="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted transition hover:bg-ui-error/12 hover:text-ui-error"
                              title={props.t().workspaceRemoveFolderTooltip}
                              onClick={() => handleRemoveFolder(folder.id)}
                            >
                              <TrashIcon size={12} />
                            </button>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>

                <Show
                  when={nonPersonalOrAllSpaces().length > 0}
                  fallback={
                    <div class="text-[0.7188rem] text-ui-muted">
                      {props.t().workspaceNoSpacesAvailable}
                    </div>
                  }
                >
                  <div class="mt-1 flex flex-col gap-2 rounded-lg border border-ag-rim bg-ag-card/70 p-2.5">
                    <span class="text-[0.6875rem] font-semibold text-ui-muted">
                      {props.t().workspaceAddFolderLabel}
                    </span>
                    <div class="flex flex-wrap items-center gap-1.5">
                      <select
                        class="h-8 min-w-[140px] flex-1 rounded-md border border-ag-rim-strong bg-ag-floating px-2 font-[inherit] text-[0.75rem] text-ui-ink outline-none focus:border-ui-primary"
                        data-testid="workspace-space-select"
                        value={selectedSpaceHex()}
                        onChange={(ev) => {
                          const hex = ev.currentTarget.value;
                          setSelectedSpaceHex(hex);
                          const sp = nonPersonalOrAllSpaces().find(
                            (s) => s.spaceHex === hex,
                          );
                          if (sp) setWritableChoice(sp.canWrite);
                        }}
                      >
                        <For each={nonPersonalOrAllSpaces()}>
                          {(sp) => (
                            <option value={sp.spaceHex}>{sp.name}</option>
                          )}
                        </For>
                      </select>
                      <input
                        type="text"
                        class="h-8 min-w-[120px] flex-1 rounded-md border border-ag-rim-strong bg-ag-floating px-2 font-mono text-[0.75rem] text-ui-ink outline-none focus:border-ui-primary"
                        data-testid="workspace-subpath-input"
                        placeholder={props.t().workspaceSubpathPlaceholder}
                        value={subpathInput()}
                        onInput={(ev) => setSubpathInput(ev.currentTarget.value)}
                      />
                    </div>
                    <div class="flex items-center justify-between gap-2">
                      <label class="inline-flex cursor-pointer items-center gap-1.5 text-[0.7188rem] text-ui-muted select-none">
                        <input
                          type="checkbox"
                          checked={
                            Boolean(selectedSpace()?.canWrite) && writableChoice()
                          }
                          disabled={!selectedSpace()?.canWrite}
                          onChange={(ev) =>
                            setWritableChoice(ev.currentTarget.checked)
                          }
                        />
                        <span>
                          {Boolean(selectedSpace()?.canWrite) && writableChoice()
                            ? props.t().readWriteTag
                            : props.t().readOnlyTag}
                        </span>
                        <Show when={!selectedSpace()?.canWrite}>
                          <LockIcon size={11} class="opacity-70" />
                        </Show>
                      </label>
                      <button
                        type="button"
                        disabled={!selectedSpace() || mounting()}
                        data-testid="workspace-mount-folder-btn"
                        class="inline-flex h-7 cursor-pointer items-center gap-1 rounded-md border border-ui-primary/35 bg-ui-primary/12 px-2.5 font-[inherit] text-[0.7188rem] font-semibold text-ui-primary transition hover:bg-ui-primary/18 disabled:cursor-not-allowed disabled:opacity-50"
                        onClick={() => void handleAddSpaceFolder()}
                      >
                        <PlusIcon size={12} />
                        <span>{props.t().workspaceAddMountAction}</span>
                      </button>
                    </div>
                  </div>
                </Show>
              </div>

              <div class="flex flex-col gap-1.5">
                <label class="text-[0.75rem] font-semibold text-ui-ink">
                  {props.t().workspaceDefaultModeLabel}
                </label>
                <select
                  class="h-8 rounded-lg border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] text-ui-ink outline-none focus:border-ui-primary"
                  data-testid="workspace-default-mode-select"
                  value={defaultRuntimeMode()}
                  onChange={(ev) =>
                    setDefaultRuntimeMode(ev.currentTarget.value as RuntimeMode | "")
                  }
                >
                  <option value="">{props.t().workspaceDefaultModeInherit}</option>
                  <option value="approval-required">
                    {props.t().runtimeModeApproval}
                  </option>
                  <option value="auto">{props.t().runtimeModeAuto}</option>
                  <option value="read-only">{props.t().runtimeModeReadOnly}</option>
                </select>
              </div>

              <Show when={localError()}>
                {(err) => (
                  <div class="rounded-lg border border-ui-error/35 bg-ui-error/10 px-3 py-2 text-[0.75rem] text-ui-error">
                    {err()}
                  </div>
                )}
              </Show>
            </div>

            <div class="flex items-center justify-between gap-2 border-t border-ag-rim px-4 py-3">
              <div>
                <Show
                  when={
                    props.state.open &&
                    props.state.mode === "edit" &&
                    props.onDelete
                  }
                >
                  <button
                    type="button"
                    class="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-transparent bg-transparent px-2.5 font-[inherit] text-[0.75rem] font-medium text-ui-error transition hover:bg-ui-error/10"
                    data-testid="workspace-delete-btn"
                    onClick={() => {
                      const st = props.state;
                      if (st.open && st.mode === "edit" && props.onDelete) {
                        void props.onDelete(st.workspace.id).then(() => props.onClose());
                      }
                    }}
                  >
                    <TrashIcon size={13} />
                    <span>{props.t().deleteWorkspaceAction}</span>
                  </button>
                </Show>
              </div>
              <div class="flex items-center gap-2">
                <NsButton
                  type="button"
                  variant="outlined"
                  size="sm"
                  onClick={props.onClose}
                >
                  {props.t().cancelAction}
                </NsButton>
                <NsButton
                  type="button"
                  size="sm"
                  disabled={!name().trim() || saving()}
                  data-testid="workspace-submit-btn"
                  onClick={() => void handleSubmit()}
                >
                  <span>
                    {props.state.open && props.state.mode === "edit"
                      ? props.t().workspaceSaveAction
                      : props.t().workspaceCreateAction}
                  </span>
                </NsButton>
              </div>
            </div>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
